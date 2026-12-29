// SPDX-License-Identifier: BUSL-1.1

/**
 * Unit tests for the Tenant scanner-queue consumer (`processScanMessage` +
 * `handleScanQueue` in `src/tenants/queue-consumer.ts`).
 *
 * Strategy:
 *   - Mock `handleToolsCall` so we can drive isError/throw outcomes per case
 *     without DNS or KV side effects.
 *   - Use a recording D1 fake (mirrors `routes.integration.test.ts`) for the
 *     per-tenant DB so we can assert "wrote N rows" + the SQL/binds shape.
 *   - Spread `cloudflare:test` `env` so `parseScoringConfigCached` etc. don't
 *     trip on missing globals.
 *
 * One observable behaviour per test (TDD discipline).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { env, createExecutionContext } from 'cloudflare:test';
import { resetTenantResolverCache } from '../../src/tenants/tenant-resolver';
import * as dnsFingerprint from '../../src/tenants/dns-fingerprint';
import { parseScoringConfigCached } from '../../src/lib/scoring-config';
import { SCORING_MODEL_VERSION, computeScoringConfigHash } from '../../src/lib/scoring-version';
import { emitScanCapture, makeScanDomainResult } from '../helpers/scan-capture';

// Hoisted mock state so vi.mock factory can read it.
const handleToolsCallMock = vi.hoisted(() =>
	vi.fn<
		(...args: unknown[]) => Promise<{ isError?: boolean; content: unknown[] }>
	>(),
);

vi.mock('../../src/handlers/tools', () => ({
	handleToolsCall: handleToolsCallMock,
}));

const TEST_TENANT_ID = 'tenant-1';
const TEST_TENANT_BINDING = 'TENANT_DB_TENANT_1';
const REGISTRY_LOOKUP_SQL =
	'SELECT id, super_tenant_id, d1_db_id, routing_mode, active FROM sub_tenants WHERE id = ? LIMIT 1';
const SCAN_COMPLETION_PROBE_SQL =
	'SELECT s.id, s.finding_count, COUNT(f.id) AS persisted_findings ' +
	'FROM scans s LEFT JOIN findings f ON f.scan_id = s.id AND f.domain = s.domain ' +
	'WHERE s.cycle_id = ? AND s.domain = ? ' +
	'GROUP BY s.id, s.finding_count ' +
	'LIMIT 1';
const COMPLETED_SCANS_SQL = `
	SELECT COUNT(*) AS completed_total FROM scans s
	WHERE s.cycle_id = ?
	  AND (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.domain = s.domain) >= COALESCE(s.finding_count, 0)
`;
const SYNC_COMPLETED_SQL = 'UPDATE tenant_cycles SET completed_total = MAX(completed_total, ?) WHERE id = ? AND sub_tenant_id = ?';
// One-domain cycle: every message reaches the expected total, so it recounts.
const CYCLE_TOTALS_SQL = 'SELECT expected_total, errored_total FROM tenant_cycles WHERE id = ? AND sub_tenant_id = ?';
const SAVED_SCANS_SQL = 'SELECT COUNT(*) AS saved FROM scans WHERE cycle_id = ?';
const SCANS_INSERT_SQL =
	'INSERT INTO scans (id, domain, scan_at, score, grade, maturity_stage, finding_count, result_json, cycle_id) ' +
	'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)';
const FINDINGS_INSERT_SQL =
	'INSERT INTO findings (id, scan_id, domain, category, severity, title, detail, metadata) ' +
	'VALUES (?, ?, ?, ?, ?, ?, ?, ?)';
const SCAN_STAMP_SOURCE_SQL = 'SELECT scan_at, score, grade FROM scans WHERE id = ?';
const STAMP_PREFIX = 'UPDATE domains SET last_scanned_at = ?';
const MARK_DOMAIN_SCANNED_SQL =
	'UPDATE domains SET last_scanned_at = ?, last_score = ?, last_grade = COALESCE(?, last_grade) ' +
	'WHERE domain = ? AND (last_scanned_at IS NULL OR last_scanned_at < ?)';
const DELETE_FINDINGS_FOR_SCAN_SQL = 'DELETE FROM findings WHERE scan_id = ?';
const DELETE_SCAN_SQL = 'DELETE FROM scans WHERE id = ?';

type RecordedCall = { sql: string; binds: unknown[] };

interface MakeMockD1Options {
	rowsBySql?: Record<string, unknown[]>;
	throwOnSql?: Set<string>;
	/**
	 * SQ-179: throw a specific (named) error on the FIRST `.run()` for the given
	 * SQL, then succeed on every subsequent call for that same SQL. Models a
	 * transient D1 write failure — e.g. `persistScan`'s SCANS_INSERT_SQL failing
	 * once while `writeDlqRow`'s later insert of the same SQL still succeeds —
	 * without the blanket always-throw semantics of `throwOnSql`.
	 */
	throwOnRunOnce?: Map<string, Error>;
}

function makeMockD1(opts: MakeMockD1Options = {}) {
	const rowsBySql = opts.rowsBySql ?? {};
	const throwOnSql = opts.throwOnSql ?? new Set<string>();
	const throwOnRunOnce = opts.throwOnRunOnce ?? new Map<string, Error>();
	const calls: RecordedCall[] = [];
	const db: D1Database = {
		prepare(sql: string) {
			let binds: unknown[] = [];
			const stmt = {
				bind(...args: unknown[]) {
					binds = args;
					return stmt;
				},
				async first<T = unknown>(): Promise<T | null> {
					calls.push({ sql, binds });
					if (throwOnSql.has(sql)) throw new Error('d1_first_failed');
					const rows = rowsBySql[sql] ?? [];
					return (rows[0] as T | undefined) ?? null;
				},
				async all<T = unknown>() {
					calls.push({ sql, binds });
					if (throwOnSql.has(sql)) throw new Error('d1_all_failed');
					const rows = rowsBySql[sql] ?? [];
					return { results: rows as T[], success: true, meta: {} } as unknown as D1Result<T>;
				},
				async run() {
					calls.push({ sql, binds });
					if (throwOnSql.has(sql)) throw new Error('d1_run_failed');
					const onceErr = throwOnRunOnce.get(sql);
					if (onceErr) {
						throwOnRunOnce.delete(sql);
						throw onceErr;
					}
					return {
						success: true,
						meta: { changes: 1, last_row_id: 0, duration: 0, rows_read: 0, rows_written: 1, size_after: 0 },
					} as unknown as D1Response;
				},
				async raw() {
					calls.push({ sql, binds });
					return [] as unknown[];
				},
			};
			return stmt as unknown as D1PreparedStatement;
		},
		async batch<T = unknown>(stmts: D1PreparedStatement[]): Promise<D1Result<T>[]> {
			const out: D1Result<T>[] = [];
			for (const s of stmts) {
				const r = (await (s as unknown as { run: () => Promise<unknown> }).run()) as D1Result<T>;
				out.push(r);
			}
			return out;
		},
		async exec() {
			return { count: 0, duration: 0 } as unknown as D1ExecResult;
		},
		dump() {
			throw new Error('not implemented');
		},
		withSession() {
			throw new Error('not implemented');
		},
	} as unknown as D1Database;
	return { db, calls };
}

function buildEnv(overrides: Record<string, unknown> = {}) {
	const registry = makeMockD1({
		rowsBySql: {
			[REGISTRY_LOOKUP_SQL]: [
				{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'fake-d1-uuid', active: 1 },
			],
		},
	});
	const tenant = makeMockD1();
	const customEnv = {
		...env,
		TENANT_REGISTRY_DB: registry.db,
		[TEST_TENANT_BINDING]: tenant.db,
		...overrides,
	};
	return { customEnv, registryCalls: registry.calls, tenantCalls: tenant.calls };
}

function makeCtx() {
	const ctx = createExecutionContext();
	return { waitUntil: (p: Promise<unknown>) => ctx.waitUntil(p) };
}

/** Parse all structured JSON objects emitted via console.log (mirrors test/audit.spec.ts). */
function getConsoleLogs(spy: ReturnType<typeof vi.spyOn>): Record<string, unknown>[] {
	const logs: Record<string, unknown>[] = [];
	for (const call of spy.mock.calls) {
		const arg = call[0];
		if (typeof arg === 'string') {
			try {
				logs.push(JSON.parse(arg) as Record<string, unknown>);
			} catch {
				// not JSON, skip
			}
		}
	}
	return logs;
}

beforeEach(() => {
	resetTenantResolverCache();
	handleToolsCallMock.mockReset();
});
afterEach(() => {
	resetTenantResolverCache();
	vi.restoreAllMocks();
});

describe('processScanMessage', () => {
	const validMsg = {
		cycle_id: 'cycle_test_001',
		sub_tenant_id: TEST_TENANT_ID,
		domain: 'example.com',
	};

	it.each(['matching', 'changed', 'failed', 'partial', 'servfail'])('checks scheduled DNS after a delay (%s)', async (state) => {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { reusableScan } = await import('../../src/tenants/scan-reuse');
		const { customEnv, tenantCalls } = buildEnv({ SCORING_CONFIG: undefined });
		const configHash = computeScoringConfigHash(parseScoringConfigCached(undefined));
		const dns: dnsFingerprint.DnsQueryFn = async (name) => ({
			Status: 0, TC: false, RD: true, RA: true, AD: false, CD: false, Question: [],
			Answer: [{ name, type: 16, TTL: 60, data: '"v=spf1 -all"' }],
		});
		const fp = await dnsFingerprint.computeFingerprint(validMsg.domain, { dnsQuery: dns });
		if (fp.kind !== 'ok') throw new Error('fixture fingerprint');
		const dnsQuery: dnsFingerprint.DnsQueryFn = async (domain, type) => {
			if (state === 'failed' || (state === 'partial' && type === 'MX')) throw new Error('lookup failed');
			const result = await dns(domain, type);
			if (state === 'servfail' && type === 'MX') return { ...result, Status: 2 };
			return state === 'changed' ? { ...result, Answer: [] } : result;
		};
		handleToolsCallMock.mockImplementation(async (_call, _kv, options) => {
			(options as { scanResultCapture: (r: unknown) => void }).scanResultCapture({
				...makeScanDomainResult(validMsg.domain, { measuredAt: 4500 }), scoringConfigHash: configHash,
			});
			return { content: [] };
		});
		const msg = { ...validMsg, force_refresh: true, fingerprint: fp.fingerprint, fingerprint_at: 1 };
		expect(await processScanMessage(msg, 1, customEnv, { ...makeCtx(), now: () => 5000, dnsQuery })).toBe('ack');
		const insert = tenantCalls.find((c) => c.sql === SCANS_INSERT_SQL)!.binds;
		expect(insert[2]).toBe(4500);
		const result_json = insert[7] as string;
		const matching = state === 'matching';
		expect(JSON.parse(result_json)).toMatchObject({ score: 80, observedFingerprint: matching ? fp.fingerprint : null });
		expect(!!reusableScan({ result_json, scan_at: 4500 }, 5001, configHash)).toBe(matching);
		expect(tenantCalls.some((c) => c.sql.startsWith(STAMP_PREFIX))).toBe(matching);
	});

	it('accepts legacy messages and only accepts a complete, forced DNS observation', async () => {
		const { ScanQueueMessageSchema } = await import('../../src/schemas/tenant-internal');
		const observed = { ...validMsg, fingerprint: 'b'.repeat(32), fingerprint_at: 123, force_refresh: true };
		expect(ScanQueueMessageSchema.safeParse(validMsg).success).toBe(true);
		expect(ScanQueueMessageSchema.safeParse(observed).success).toBe(true);
		for (const invalid of [
			{ fingerprint: undefined }, { fingerprint_at: undefined }, { force_refresh: false }, { force_refresh: undefined },
			{ fingerprint: 'g'.repeat(32) }, { fingerprint: 'a' }, { fingerprint_at: -1 }, { fingerprint_at: 1.5 },
		]) expect(ScanQueueMessageSchema.safeParse({ ...observed, ...invalid }).success).toBe(false);
	});

	it.each([
		[23, false, 'match', true],
		[24, false, 'match', false],
		[25, false, 'match', false],
		[-1, false, 'match', false],
		[1, true, 'match', false],
		[1, false, 'different', false],
		[1, false, 'match', false, 'b'.repeat(32)],
	] as const)('age %ih, forced %s, fingerprint %s, reuses %s', async (hours, force_refresh, fingerprint, reuse, observedFingerprint?: string) => {
		const now = Date.now();
		const scan_at = now - hours * 3600000;
		const findings = [{ category: 'spf', severity: 'low', title: 'spf_soft', detail: '~all' }];
		const prior = {
			score: 74, grade: 'C+', maturityStage: 3, findings, refusedLookups: 0, observedFingerprint: observedFingerprint ?? 'a'.repeat(32),
			scoringModelVersion: SCORING_MODEL_VERSION,
			scoringConfigHash: computeScoringConfigHash(parseScoringConfigCached(undefined)),
		};
		const tenant = makeMockD1({ rowsBySql: {
			'SELECT result_json, scan_at FROM scans WHERE domain = ? ORDER BY scan_at DESC LIMIT 1': [{ result_json: JSON.stringify(prior), scan_at }],
			'SELECT fingerprint FROM domains WHERE domain = ?': [{ fingerprint: 'a'.repeat(32) }],
		} });
		const batch = vi.spyOn(tenant.db, 'batch');
		vi.spyOn(dnsFingerprint, 'computeFingerprint').mockResolvedValue({
			kind: 'ok', fingerprint: fingerprint === 'match' ? 'a'.repeat(32) : 'b'.repeat(32),
		} as Awaited<ReturnType<typeof dnsFingerprint.computeFingerprint>>);
		handleToolsCallMock.mockImplementation(async (_call, _kv, options) => {
			emitScanCapture(options, validMsg.domain);
			return { content: [] };
		});
		const { customEnv } = buildEnv({ [TEST_TENANT_BINDING]: tenant.db, SCORING_CONFIG: undefined });
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		expect(await processScanMessage({ ...validMsg, force_refresh }, 1, customEnv, { ...makeCtx(), now: () => now })).toBe('ack');
		expect(batch).toHaveBeenCalledOnce();
		const inserts = tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL);
		expect(inserts).toHaveLength(1);
		expect(inserts[0]!.binds[8]).toBe(validMsg.cycle_id);
		expect(inserts[0]!.binds[2]).toBe(reuse ? scan_at : now);
		expect(tenant.calls.find((c) => c.sql === MARK_DOMAIN_SCANNED_SQL)?.binds[0]).toBe(reuse ? scan_at : now);
		if (reuse) {
			expect(handleToolsCallMock).not.toHaveBeenCalled();
			expect(tenant.calls.find((c) => c.sql === FINDINGS_INSERT_SQL)?.binds.slice(3, 7)).toEqual(['spf', 'low', 'spf_soft', '~all']);
		} else {
			expect(handleToolsCallMock).toHaveBeenCalledOnce();
			expect(handleToolsCallMock.mock.calls[0]?.[2]).toMatchObject({ forceRefresh: true });
		}
	});

	it('returns ack on the happy path and writes 1 scan row + a single batched findings INSERT', async () => {
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', {
				score: 90,
				grade: 'A',
				findings: [
					{ category: 'spf', severity: 'info', title: 'spf_ok', detail: 'looks good' },
					{ category: 'spf', severity: 'low', title: 'spf_pct', detail: 'pct=100' },
				],
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		const outcome = await processScanMessage(validMsg, 1, customEnv, makeCtx());
		expect(outcome).toBe('ack');

		// T3: 2 findings now batch into ONE multi-row INSERT (not 2 sequential rows).
		const scanInserts = tenantCalls.filter((c) => c.sql === SCANS_INSERT_SQL);
		const findingInserts = tenantCalls.filter((c) => c.sql.startsWith('INSERT INTO findings'));
		expect(scanInserts.length).toBe(1);
		expect(findingInserts.length).toBe(1);
		// 2 findings × 8 columns = 16 bound params in the single statement.
		expect(findingInserts[0]!.binds.length).toBe(16);
	});

	it('persists the captured score/grade/maturity/result_json rather than nulls', async () => {
		// Regression guard: the scan paths subscribed to `resultCapture`, which
		// scan_domain never invokes, so every row landed with null score, null
		// grade, null result_json and finding_count 0 — a silently empty scan.
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', {
				score: 74,
				grade: 'C+',
				maturityStage: 3,
				findings: [{ category: 'spf', severity: 'low', title: 'spf_soft', detail: '~all' }],
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');

		const scanInsert = tenantCalls.find((c) => c.sql === SCANS_INSERT_SQL);
		expect(scanInsert).toBeDefined();
		// Column order: id, domain, scan_at, score, grade, maturity_stage, finding_count, result_json, cycle_id
		const [, domain, , score, grade, maturityStage, findingCount, resultJson] = scanInsert!.binds;
		expect(domain).toBe('example.com');
		expect(score).toBe(74);
		expect(grade).toBe('C+');
		expect(maturityStage).toBe(3);
		expect(findingCount).toBe(1);
		expect(typeof resultJson).toBe('string');
		expect(JSON.parse(resultJson as string)).toMatchObject({ score: 74, grade: 'C+', maturityStage: 3 });
	});

	it('stamps domains.last_scanned_at/last_score/last_grade with the persisted scan, after the scan row (SQ-496)', async () => {
		// Regression: nothing wrote last_scanned_at, so the weekly dispatcher saw every
		// domain as never scanned, re-enqueued the same first 500 every tick and never
		// let the fingerprint skip fire.
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', { score: 74, grade: 'C+', findings: [] });
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');

		const scanIndex = tenantCalls.findIndex((c) => c.sql === SCANS_INSERT_SQL);
		const stampIndex = tenantCalls.findIndex((c) => c.sql.startsWith('UPDATE domains SET last_scanned_at = ?'));
		expect(stampIndex).toBeGreaterThan(scanIndex);
		expect(scanIndex).toBeGreaterThanOrEqual(0);
		const scanAt = tenantCalls[scanIndex]!.binds[2];
		// The trailing bind is the monotonic guard: a stale redelivery cannot move the stamp back.
		expect(tenantCalls[stampIndex]!.binds).toEqual([scanAt, 74, 'C+', 'example.com', scanAt]);
	});

	it('threads the injected clock into scan_at and the stamp, so a test never races Date.now()', async () => {
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', { score: 74, grade: 'C+', findings: [] });
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		expect(await processScanMessage(validMsg, 1, customEnv, { ...makeCtx(), now: () => 1_234_567 })).toBe('ack');

		expect(tenantCalls.find((c) => c.sql === SCANS_INSERT_SQL)!.binds[2]).toBe(1_234_567);
		expect(tenantCalls.find((c) => c.sql.startsWith(STAMP_PREFIX))!.binds).toEqual([1_234_567, 74, 'C+', 'example.com', 1_234_567]);
	});

	it('does not advance last_scanned_at for an ungraded scan (null score), so the domain stays due (SQ-496)', async () => {
		// An inconclusive scan (NXDOMAIN, SERVFAIL, scoring failure) reports overall/grade null.
		// Stamping it would hide a never-measured domain for a full interval, and writing a
		// grade for it would fabricate a failing measurement.
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			const ungraded = makeScanDomainResult('example.com');
			(runtimeOptions as { scanResultCapture: (r: unknown) => void }).scanResultCapture({
				...ungraded,
				score: { ...ungraded.score, overall: null, grade: null },
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');

		// Positive control: the scan row WAS persisted, with the null score, so the absent
		// stamp below is the rule applying, not the scan failing to run.
		const scanInsert = tenantCalls.find((c) => c.sql === SCANS_INSERT_SQL);
		expect(scanInsert).toBeDefined();
		expect(scanInsert!.binds[3]).toBeNull();
		expect(scanInsert!.binds[4]).toBeNull();
		expect(tenantCalls.some((c) => c.sql.startsWith('UPDATE domains'))).toBe(false);
	});

	it('does not stamp last_scanned_at for a dead-lettered domain that was never measured (SQ-496)', async () => {
		handleToolsCallMock.mockResolvedValue({ isError: true, content: [{ type: 'text', text: 'tool_failed' }] });
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		expect(await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx())).toBe('ack');
		// Not vacuous: the DLQ marker row (null score) was written, and no domains write of any kind followed.
		expect(tenantCalls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(1);
		expect(tenantCalls.some((c) => c.sql.startsWith('UPDATE domains'))).toBe(false);
	});

	describe("'complete' redelivery re-stamps a missed stamp (SQ-496)", () => {
		function tenantWithCompleteScan(scanRow: { scan_at: number; score: number | null; grade: string | null }, failFirstStamp = false) {
			const registry = makeMockD1({
				rowsBySql: {
					// A cached tenant is re-checked for `active` on the next delivery.
					'SELECT active FROM sub_tenants WHERE id = ? LIMIT 1': [{ active: 1 }],
					[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 }],
				},
			});
			const tenant = makeMockD1({
				rowsBySql: {
					[SCAN_COMPLETION_PROBE_SQL]: [{ id: 'durable-scan', finding_count: 2, persisted_findings: 2 }],
					[SCAN_STAMP_SOURCE_SQL]: [scanRow],
				},
				throwOnRunOnce: failFirstStamp ? new Map([[MARK_DOMAIN_SCANNED_SQL, new Error('d1_stamp_failed')]]) : undefined,
			});
			return { tenant, customEnv: { ...env, TENANT_REGISTRY_DB: registry.db, [TEST_TENANT_BINDING]: tenant.db } };
		}

		it('stamps from the persisted scan row, without rescanning or inserting another scan', async () => {
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			const { tenant, customEnv } = tenantWithCompleteScan({ scan_at: 5_000, score: 74, grade: 'C+' });

			expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');

			expect(tenant.calls).toContainEqual({ sql: SCAN_STAMP_SOURCE_SQL, binds: ['durable-scan'] });
			expect(tenant.calls.find((c) => c.sql.startsWith(STAMP_PREFIX))!.binds).toEqual([5_000, 74, 'C+', 'example.com', 5_000]);
			expect(tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(0);
			expect(handleToolsCallMock).not.toHaveBeenCalled();
		});

		it('is idempotent: repeated redeliveries issue the identical guarded stamp', async () => {
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			const { tenant, customEnv } = tenantWithCompleteScan({ scan_at: 5_000, score: 74, grade: 'C+' });

			expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');
			expect(await processScanMessage(validMsg, 2, customEnv, makeCtx())).toBe('ack');

			const stamps = tenant.calls.filter((c) => c.sql.startsWith(STAMP_PREFIX));
			expect(stamps).toHaveLength(2);
			expect(stamps[1]).toEqual(stamps[0]);
			// The guard that makes it a no-op once stamped (and keeps it monotonic).
			expect(stamps[0]!.sql).toContain('last_scanned_at IS NULL OR last_scanned_at < ?');
		});

		it('does not stamp when the persisted scan is ungraded (null score), such as a queue_dlq marker', async () => {
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			const { tenant, customEnv } = tenantWithCompleteScan({ scan_at: 5_000, score: null, grade: null });

			expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');

			expect(tenant.calls).toContainEqual({ sql: SCAN_STAMP_SOURCE_SQL, binds: ['durable-scan'] });
			expect(tenant.calls.some((c) => c.sql.startsWith('UPDATE domains'))).toBe(false);
		});

		it('still acks when the re-stamp itself fails: it is best-effort and never blocks progress', async () => {
			const { processScanMessage } = await import('../../src/tenants/queue-consumer');
			const { tenant, customEnv } = tenantWithCompleteScan({ scan_at: 5_000, score: 74, grade: 'C+' }, true);

			expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('ack');
			// The next redelivery retries the stamp and succeeds.
			expect(await processScanMessage(validMsg, 2, customEnv, makeCtx())).toBe('ack');
			expect(tenant.calls.filter((c) => c.sql.startsWith(STAMP_PREFIX))).toHaveLength(2);
		});
	});

	it('returns ack without writing when an existing scan row is found (idempotency)', async () => {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const registry = makeMockD1({
			rowsBySql: {
				[REGISTRY_LOOKUP_SQL]: [
					{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 },
				],
			},
		});
		const tenant = makeMockD1({
			rowsBySql: {
				[SCAN_COMPLETION_PROBE_SQL]: [{ id: 'pre-existing-scan-row', finding_count: 2, persisted_findings: 2 }],
			},
		});
		const customEnv = {
			...env,
			TENANT_REGISTRY_DB: registry.db,
			[TEST_TENANT_BINDING]: tenant.db,
		};

		const outcome = await processScanMessage(validMsg, 1, customEnv, makeCtx());
		expect(outcome).toBe('ack');
		expect(tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(0);
		expect(tenant.calls.filter((c) => c.sql === FINDINGS_INSERT_SQL)).toHaveLength(0);
		expect(handleToolsCallMock).not.toHaveBeenCalled();
	});

	it('retries a registry write failure after persistence, then repairs progress without rescanning or double counting', async () => {
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const failures = new Set([SYNC_COMPLETED_SQL]);
		const registry = makeMockD1({
			throwOnSql: failures,
			rowsBySql: {
				[CYCLE_TOTALS_SQL]: [{ expected_total: 1, errored_total: 0 }],
				'SELECT active FROM sub_tenants WHERE id = ? LIMIT 1': [{ active: 1 }],
				[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 }],
			},
		});
		const rows: Record<string, unknown[]> = { [COMPLETED_SCANS_SQL]: [{ completed_total: 1 }], [SAVED_SCANS_SQL]: [{ saved: 1 }] };
		const tenant = makeMockD1({ rowsBySql: rows });
		const customEnv = { ...env, TENANT_REGISTRY_DB: registry.db, [TEST_TENANT_BINDING]: tenant.db };
		handleToolsCallMock.mockImplementation(async (_call, _kv, options) => {
			emitScanCapture(options, validMsg.domain, { score: 90, grade: 'A', findings: [] });
			return { isError: false, content: [] };
		});
		expect(await processScanMessage(validMsg, 1, customEnv, makeCtx())).toBe('retry');
		rows[SCAN_COMPLETION_PROBE_SQL] = [{ id: 'durable-scan', finding_count: 0, persisted_findings: 0 }];
		// Even the final scan attempt cannot silently acknowledge lost progress.
		expect(await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx())).toBe('retry');
		failures.clear();
		expect(await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx())).toBe('ack');
		expect(await processScanMessage(validMsg, MAX_ATTEMPTS + 1, customEnv, makeCtx())).toBe('ack');
		expect(handleToolsCallMock).toHaveBeenCalledTimes(1);
		expect(tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(1);
		expect(registry.calls.filter((c) => c.sql === SYNC_COMPLETED_SQL).map((c) => c.binds)).toEqual(
			Array.from({ length: 4 }, () => [1, validMsg.cycle_id, TEST_TENANT_ID]),
		);
	});

	it('returns ack and drops a malformed message (Zod failure, no retry)', async () => {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		const outcome = await processScanMessage({ not: 'a valid message' }, 1, customEnv, makeCtx());
		expect(outcome).toBe('ack');
		expect(tenantCalls).toHaveLength(0);
		expect(handleToolsCallMock).not.toHaveBeenCalled();
	});

	// SQ-196: a schema-parse failure is never silently dropped anymore — it
	// always logs a structured reason, and DLQs when the three identifying
	// fields recover under the lenient PoisonRecoverySchema AND the tenant
	// resolves. These two tests cover the "unrecoverable" branch (this message
	// has none of the three fields, so no D1 write is attempted, but the log
	// line still fires) and the "lenient recovery" branch (all three fields are
	// present and valid despite the .strict() violation, and the tenant
	// resolves, so a queue_dlq row is written).
	it('logs a structured tenant_queue_poison_message reason for an unrecoverable malformed message, without touching D1', async () => {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, registryCalls, tenantCalls } = buildEnv();
		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		const outcome = await processScanMessage({ not: 'a valid message' }, 1, customEnv, makeCtx());

		expect(outcome).toBe('ack');
		expect(registryCalls).toHaveLength(0);
		expect(tenantCalls).toHaveLength(0);
		expect(handleToolsCallMock).not.toHaveBeenCalled();

		const poisonLog = getConsoleLogs(consoleSpy).find(
			(l) => (l.details as Record<string, unknown> | undefined)?.message === 'tenant_queue_poison_message',
		);
		expect(poisonLog).toBeDefined();
		expect(poisonLog!.category).toBe('tenant.queue');
		const details = poisonLog!.details as Record<string, unknown>;
		expect(Array.isArray(details.issuePaths)).toBe(true);
		expect(typeof details.firstIssueMessage).toBe('string');
		// The raw body is never logged.
		expect(JSON.stringify(poisonLog)).not.toContain('not a valid message');
	});

	it('recovers the three identifying fields and writes a queue_dlq row when the tenant resolves, despite a .strict() schema violation', async () => {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, registryCalls, tenantCalls } = buildEnv();
		const body = { ...validMsg, unexpected_extra_field: 'x' };

		const outcome = await processScanMessage(body, 1, customEnv, makeCtx());

		expect(outcome).toBe('ack');
		expect(handleToolsCallMock).not.toHaveBeenCalled();
		expect(registryCalls.length).toBeGreaterThan(0);

		const findingInserts = tenantCalls.filter((c) => c.sql === FINDINGS_INSERT_SQL);
		expect(findingInserts).toHaveLength(1);
		expect(findingInserts[0]!.binds[5]).toBe('queue_dlq');
		expect(findingInserts[0]!.binds[6]).toMatch(/^schema_invalid:/);
	});

	it('returns retry when the tenant resolver throws before the final attempt', async () => {
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const customEnv = { ...env };

		const outcome = await processScanMessage(validMsg, 1, customEnv, makeCtx());
		expect(outcome).toBe('retry');
		expect(handleToolsCallMock).not.toHaveBeenCalled();
	});

	it('keeps missing registry configuration retryable at the attempt limit', async () => {
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const customEnv = { ...env };

		const outcome = await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx());
		expect(outcome).toBe('retry');
		expect(handleToolsCallMock).not.toHaveBeenCalled();
	});

	it('does not treat a partial scan row as idempotently complete', async () => {
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', {
				score: 90,
				grade: 'A',
				findings: [{ category: 'spf', severity: 'info', title: 'spf_ok', detail: 'looks good' }],
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const registry = makeMockD1({
			rowsBySql: {
				[REGISTRY_LOOKUP_SQL]: [
					{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 },
				],
			},
		});
		const tenant = makeMockD1({
			rowsBySql: {
				[SCAN_COMPLETION_PROBE_SQL]: [{ id: 'partial-scan-row', finding_count: 2, persisted_findings: 0 }],
			},
		});
		const customEnv = {
			...env,
			TENANT_REGISTRY_DB: registry.db,
			[TEST_TENANT_BINDING]: tenant.db,
		};

		const outcome = await processScanMessage(validMsg, 1, customEnv, makeCtx());
		expect(outcome).toBe('ack');
		expect(tenant.calls).toContainEqual({ sql: DELETE_FINDINGS_FOR_SCAN_SQL, binds: ['partial-scan-row'] });
		expect(tenant.calls).toContainEqual({ sql: DELETE_SCAN_SQL, binds: ['partial-scan-row'] });
		expect(handleToolsCallMock).toHaveBeenCalledOnce();
		expect(tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(1);
	});

	it('returns retry when handleToolsCall returns isError on the first attempt', async () => {
		handleToolsCallMock.mockResolvedValue({
			isError: true,
			content: [{ type: 'text', text: 'tool_failed' }],
		});
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		const outcome = await processScanMessage(validMsg, 1, customEnv, makeCtx());
		expect(outcome).toBe('retry');
		expect(tenantCalls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(0);
	});

	it('returns ack and writes a DLQ scan + DLQ finding row when isError on the last attempt', async () => {
		handleToolsCallMock.mockResolvedValue({
			isError: true,
			content: [{ type: 'text', text: 'tool_failed' }],
		});
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();

		const outcome = await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx());
		expect(outcome).toBe('ack');

		const scanInserts = tenantCalls.filter((c) => c.sql === SCANS_INSERT_SQL);
		const findingInserts = tenantCalls.filter((c) => c.sql === FINDINGS_INSERT_SQL);
		expect(scanInserts).toHaveLength(1);
		expect(findingInserts).toHaveLength(1);
		const dlqFinding = findingInserts[0]!;
		expect(dlqFinding.binds[5]).toBe('queue_dlq');

		// Regression: the DLQ row used to bind a hardcoded score of 0. A domain that
		// exhausted its retries was never measured, so 0 misreported it as a real
		// catastrophic score — and being non-null, it survived any null-skipping
		// filter in the cycle-report mean. Bind positions: 3 = score, 4 = grade.
		const dlqScan = scanInserts[0]!;
		expect(dlqScan.binds[3]).toBeNull();
		expect(dlqScan.binds[3]).not.toBe(0);
		expect(dlqScan.binds[4]).toBeNull();
	});

	it('logs the persist error cause and carries it into the queue_dlq finding detail (SQ-179)', async () => {
		// Regression guard: `catch {}` around persistScan used to discard the
		// thrown error entirely, so a persist_failed DLQ row could never tell an
		// operator whether the tenant D1 write failed on a constraint, a
		// timeout, or a size limit. Force a NAMED error out of the scan-row
		// insert and assert both the structured log call and the finding detail
		// carry its name + a bounded, sanitised message.
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', { score: 90, grade: 'A', findings: [] });
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const registry = makeMockD1({
			rowsBySql: {
				[REGISTRY_LOOKUP_SQL]: [
					{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 },
				],
			},
		});

		class D1ConstraintError extends Error {
			constructor(message: string) {
				super(message);
				this.name = 'D1_ERROR';
			}
		}
		// Fails only the FIRST SCANS_INSERT_SQL run (persistScan) — the later
		// insert from writeDlqRow's own DLQ marker must still succeed.
		const tenant = makeMockD1({
			throwOnRunOnce: new Map([[SCANS_INSERT_SQL, new D1ConstraintError('UNIQUE constraint failed: scans.id')]]),
		});
		const customEnv = {
			...env,
			TENANT_REGISTRY_DB: registry.db,
			[TEST_TENANT_BINDING]: tenant.db,
		};
		const consoleSpy = vi.spyOn(console, 'log').mockImplementation(() => {});

		const outcome = await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx());
		expect(outcome).toBe('ack');

		// Structured log: category 'tenant.queue', error name, cycle_id / domain hash.
		const persistLog = getConsoleLogs(consoleSpy).find((l) => l.category === 'tenant.queue');
		expect(persistLog).toBeDefined();
		expect(persistLog!.error).toContain('UNIQUE constraint failed');
		const logDetails = persistLog!.details as Record<string, unknown>;
		expect(logDetails.errorName).toBe('D1_ERROR');
		expect(logDetails.cycleId).toBe(validMsg.cycle_id);
		expect(typeof logDetails.domainHash).toBe('string');
		expect(logDetails.domainHash).not.toBe(validMsg.domain);

		// queue_dlq finding: detail + metadata.reason carry the sanitised cause,
		// not a bare 'persist_failed'.
		const findingInserts = tenant.calls.filter((c) => c.sql === FINDINGS_INSERT_SQL);
		expect(findingInserts).toHaveLength(1);
		const detail = findingInserts[0]!.binds[6] as string;
		expect(detail).toContain('persist_failed');
		expect(detail).toContain('D1_ERROR');
		expect(detail).toContain('UNIQUE constraint failed');
		const metadata = JSON.parse(findingInserts[0]!.binds[7] as string) as { reason: string };
		expect(metadata.reason).toBe(detail);
	});

	it('retries failed DLQ progress without creating another marker or rerunning the failed scan', async () => {
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const failures = new Set([SYNC_COMPLETED_SQL]);
		const registry = makeMockD1({
			throwOnSql: failures,
			rowsBySql: {
				[CYCLE_TOTALS_SQL]: [{ expected_total: 1, errored_total: 0 }],
				'SELECT active FROM sub_tenants WHERE id = ? LIMIT 1': [{ active: 1 }],
				[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 }],
			},
		});
		const rows: Record<string, unknown[]> = { [COMPLETED_SCANS_SQL]: [{ completed_total: 1 }], [SAVED_SCANS_SQL]: [{ saved: 1 }] };
		const tenant = makeMockD1({ rowsBySql: rows });
		const customEnv = { ...env, TENANT_REGISTRY_DB: registry.db, [TEST_TENANT_BINDING]: tenant.db };
		handleToolsCallMock.mockResolvedValue({ isError: true, content: [] });
		expect(await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx())).toBe('retry');
		rows[SCAN_COMPLETION_PROBE_SQL] = [{ id: 'durable-dlq', finding_count: 1, persisted_findings: 1 }];
		failures.clear();
		expect(await processScanMessage(validMsg, MAX_ATTEMPTS + 1, customEnv, makeCtx())).toBe('ack');
		expect(handleToolsCallMock).toHaveBeenCalledTimes(1);
		expect(tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL)).toHaveLength(1);
		expect(tenant.calls.filter((c) => c.sql === FINDINGS_INSERT_SQL)).toHaveLength(1);
	});

	it('returns retry when handleToolsCall throws on a non-final attempt', async () => {
		handleToolsCallMock.mockRejectedValue(new Error('upstream_500'));
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const { customEnv } = buildEnv();

		const outcome = await processScanMessage(validMsg, 1, customEnv, makeCtx());
		expect(outcome).toBe('retry');
	});

	it('retries when both the scan and DLQ marker fail to persist on the last attempt', async () => {
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', { score: 90, grade: 'A' });
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { processScanMessage, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const registry = makeMockD1({
			rowsBySql: {
				[REGISTRY_LOOKUP_SQL]: [
					{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'x', active: 1 },
				],
			},
		});
		const tenant = makeMockD1({ throwOnSql: new Set([SCANS_INSERT_SQL]) });
		const customEnv = {
			...env,
			TENANT_REGISTRY_DB: registry.db,
			[TEST_TENANT_BINDING]: tenant.db,
		};

		const outcome = await processScanMessage(validMsg, MAX_ATTEMPTS, customEnv, makeCtx());
		expect(outcome).toBe('retry');
		expect(tenant.calls.filter((c) => c.sql === SCANS_INSERT_SQL).length).toBeGreaterThanOrEqual(1);
	});

	// NOTE: DLQ-on-queue_timeout is not directly tested here — driving the
	// 20s `QUEUE_MESSAGE_TIMEOUT_MS` race deterministically requires vitest
	// fake timers cooperating with Promise.race, which currently does not
	// fire `setTimeout` callbacks under workerd's `cloudflare:test` pool.
	// The error path is exercised by the rejecting-handleToolsCall case
	// above (same code branch — `withTimeout` simply rejects).
});

describe('a scan with DNS lookups still refused', () => {
	const validMsg = {
		cycle_id: 'cycle_test_003',
		sub_tenant_id: TEST_TENANT_ID,
		domain: 'example.com',
	};

	async function consume(attempts: number, refusedLookups: number | undefined) {
		resetTenantResolverCache();
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			(runtimeOptions as { scanResultCapture: (r: unknown) => void }).scanResultCapture({
				...makeScanDomainResult('example.com', { score: 90, grade: 'A' }),
				...(refusedLookups === undefined ? {} : { refusedLookups }),
			});
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { handleScanQueue } = await import('../../src/tenants/queue-consumer');
		const { customEnv, tenantCalls } = buildEnv();
		const ack = vi.fn();
		const retry = vi.fn();
		const batch = {
			queue: 'BV_SCANNER_QUEUE',
			messages: [{ id: 'msg-0', body: validMsg, attempts, timestamp: new Date(), ack, retry }],
		} as unknown as MessageBatch<unknown>;
		await handleScanQueue(batch, customEnv, createExecutionContext());
		return { ack, retry, writes: tenantCalls.filter((c) => /^(INSERT|UPDATE|DELETE)/.test(c.sql)) };
	}

	it('is put back on the queue with a delay and saves nothing', async () => {
		const { ack, retry, writes } = await consume(1, 3);
		expect(ack).not.toHaveBeenCalled();
		expect(retry).toHaveBeenCalledExactlyOnceWith({ delaySeconds: 60 });
		expect(writes).toEqual([]);
	});

	it('is saved with its grade on the last attempt, as a scan with no refusal is', async () => {
		const { MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const refused = await consume(MAX_ATTEMPTS, 3);
		const unrefused = await consume(MAX_ATTEMPTS, undefined);
		for (const { ack, retry, writes } of [refused, unrefused]) {
			expect(ack).toHaveBeenCalledOnce();
			expect(retry).not.toHaveBeenCalled();
			const inserts = writes.filter((c) => c.sql === SCANS_INSERT_SQL);
			expect(inserts).toHaveLength(1);
			expect(inserts[0]!.binds.slice(3, 5)).toEqual([90, 'A']);
		}
		expect(JSON.parse(refused.writes.find((c) => c.sql === SCANS_INSERT_SQL)!.binds[7] as string).refusedLookups).toBe(3);
		expect(refused.writes.map((c) => c.sql)).toEqual(unrefused.writes.map((c) => c.sql));
	});
});

describe('a message that fails for a passing reason', () => {
	const validMsg = {
		cycle_id: 'cycle_test_004',
		sub_tenant_id: TEST_TENANT_ID,
		domain: 'example.com',
	};

	async function deliver(attempts: number, overrides: Record<string, unknown> = {}) {
		const { handleScanQueue } = await import('../../src/tenants/queue-consumer');
		const { customEnv } = buildEnv(overrides);
		const ack = vi.fn();
		const retry = vi.fn();
		const batch = {
			queue: 'BV_SCANNER_QUEUE',
			messages: [{ id: 'msg-0', body: validMsg, attempts, timestamp: new Date(), ack, retry }],
		} as unknown as MessageBatch<unknown>;
		await handleScanQueue(batch, customEnv, createExecutionContext());
		return { ack, retry };
	}

	it.each([
		{ attempts: 1, delaySeconds: 30 },
		{ attempts: 2, delaySeconds: 60 },
	])('waits $delaySeconds s after failed scan attempt $attempts, so the attempts are not spent within seconds', async ({ attempts, delaySeconds }) => {
		handleToolsCallMock.mockRejectedValue(new Error('simulated scan failure'));
		const { ack, retry } = await deliver(attempts);
		expect(ack).not.toHaveBeenCalled();
		expect(retry).toHaveBeenCalledExactlyOnceWith({ delaySeconds });
	});

	it('waits after a database failure too, also past the last scan attempt', async () => {
		const { MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const failing = makeMockD1({ throwOnSql: new Set([SCAN_COMPLETION_PROBE_SQL]) });
		const { ack, retry } = await deliver(MAX_ATTEMPTS, { [TEST_TENANT_BINDING]: failing.db });
		expect(handleToolsCallMock).not.toHaveBeenCalled();
		expect(ack).not.toHaveBeenCalled();
		expect(retry).toHaveBeenCalledExactlyOnceWith({ delaySeconds: 90 });
	});
});

describe('handleScanQueue', () => {
	const validMsg = {
		cycle_id: 'cycle_test_002',
		sub_tenant_id: TEST_TENANT_ID,
		domain: 'example.com',
	};

	function makeMessageBatch(bodies: unknown[], attempts = 1) {
		const acks: number[] = [];
		const retries: number[] = [];
		const messages = bodies.map((body, i) => ({
			id: `msg-${i}`,
			body,
			attempts,
			timestamp: new Date(),
			ack: () => acks.push(i),
			retry: () => retries.push(i),
		}));
		const batch = {
			queue: 'BV_SCANNER_QUEUE',
			messages,
			ackAll: () => {
				for (let i = 0; i < messages.length; i++) acks.push(i);
			},
			retryAll: () => {
				for (let i = 0; i < messages.length; i++) retries.push(i);
			},
		} as unknown as MessageBatch<unknown>;
		return { batch, acks, retries };
	}

	it.each(['inactive', 'missing', 'outage', 'binding'])('counts exhausted tenant resolution failures (%s)', async (reason) => {
		const { handleScanQueue, MAX_ATTEMPTS } = await import('../../src/tenants/queue-consumer');
		const registry = makeMockD1({ rowsBySql: { [REGISTRY_LOOKUP_SQL]: reason === 'inactive' ? [{ active: 0 }] : [] } });
		if (reason === 'outage') vi.spyOn(registry.db, 'prepare').mockImplementation(() => {
			throw new Error('offline');
		});
		const { customEnv } = buildEnv(reason === 'binding' ? { [TEST_TENANT_BINDING]: undefined } : { TENANT_REGISTRY_DB: registry.db });
		const { batch, acks, retries } = makeMessageBatch([validMsg], MAX_ATTEMPTS);
		const counters = { poison: 0, resolutionFailures: 0 };
		const spy = vi.spyOn(console, 'log').mockImplementation(() => {});
		await handleScanQueue(batch, customEnv, createExecutionContext(), counters);
		const terminal = reason === 'inactive' || reason === 'missing';
		expect(acks).toEqual(terminal ? [0] : []);
		expect(retries).toEqual(terminal ? [] : [0]);
		expect(counters).toEqual({ poison: 0, resolutionFailures: 1 });
		expect(getConsoleLogs(spy)).toContainEqual(expect.objectContaining({
			details: expect.objectContaining({ message: 'tenant_queue_resolution_failed', terminal }),
		}));
	});

	it('routes ack/retry per-message based on processScanMessage outcome', async () => {
		handleToolsCallMock.mockImplementation(async (_call, _kv, runtimeOptions) => {
			emitScanCapture(runtimeOptions, 'example.com', { score: 90, grade: 'A' });
			return { isError: false, content: [{ type: 'text', text: 'ok' }] };
		});
		const { handleScanQueue } = await import('../../src/tenants/queue-consumer');
		const { customEnv } = buildEnv();
		const ctx = createExecutionContext();
		const { batch, acks, retries } = makeMessageBatch([
			validMsg,
			{ not: 'valid' },
		]);
		await handleScanQueue(batch, customEnv, ctx);
		expect(acks).toEqual([0, 1]);
		expect(retries).toEqual([]);
	});
});
