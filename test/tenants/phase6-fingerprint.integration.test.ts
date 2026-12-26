// SPDX-License-Identifier: BUSL-1.1
import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { parseScoringConfigCached } from '../../src/lib/scoring-config';
import { SCORING_MODEL_VERSION, computeScoringConfigHash } from '../../src/lib/scoring-version';
import { emitScanCapture } from '../helpers/scan-capture';
import worker from '../../src';
import { resetTenantResolverCache } from '../../src/tenants/tenant-resolver';
import * as dnsFingerprint from '../../src/tenants/dns-fingerprint';
import { handleToolsCall } from '../../src/handlers/tools';

vi.mock('../../src/handlers/tools');

const TEST_INTERNAL_KEY = 'tenant-orchestrator-internal-key';
const TEST_TENANT_ID = 'tenant-1';
const TEST_TENANT_BINDING = 'TENANT_DB_TENANT_1';

type TestEnv = typeof env & {
	BV_MCP_TENANT_KEY?: string;
	REQUIRE_INTERNAL_AUTH?: string;
	TENANT_REGISTRY_DB?: D1Database;
	[k: string]: unknown;
};

function makeMockD1(rowsBySql: Record<string, unknown[]> = {}) {
	const calls: Array<{ sql: string; binds: unknown[] }> = [];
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
					const rows = rowsBySql[sql] ?? [];
					return (rows[0] as T | undefined) ?? null;
				},
				async all<T = unknown>() {
					calls.push({ sql, binds });
					const rows = rowsBySql[sql] ?? [];
					return { results: rows as T[], success: true, meta: {} } as unknown as D1Result<T>;
				},
				async run() {
					calls.push({ sql, binds });
					return { success: true, meta: {} } as unknown as D1Response;
				},
			};
			return stmt as unknown as D1PreparedStatement;
		},
		batch: (statements: D1PreparedStatement[]) => Promise.all(statements.map((statement) => statement.run())),
	} as unknown as D1Database;
	return { db, calls };
}

const REGISTRY_LOOKUP_SQL = 'SELECT id, super_tenant_id, d1_db_id, routing_mode, active FROM sub_tenants WHERE id = ? LIMIT 1';

describe('Phase 6 Fingerprint Pre-flight Integration', () => {
	beforeEach(() => {
		resetTenantResolverCache();
		vi.restoreAllMocks();
		vi.clearAllMocks();
	});

	it.each([23, 24, 25, -1])('checks direct scan age at %ih', async (hours) => {
		const now = Date.now();
		vi.spyOn(Date, 'now').mockReturnValue(now);
		vi.mocked(handleToolsCall).mockImplementation(async (_call, _kv, options) => {
			emitScanCapture(options, 'example.com');
			return { isError: false, content: [] };
		});
		const e = env as TestEnv;
		e.BV_MCP_TENANT_KEY = TEST_INTERNAL_KEY;
		e.REQUIRE_INTERNAL_AUTH = 'true';

		const lastScanResult = { score: 95, grade: 'A+', maturityStage: 3,
			findings: [{ category: 'spf', severity: 'low', title: 'spf_soft', detail: '~all' }],
			scoringModelVersion: SCORING_MODEL_VERSION,
			scoringConfigHash: computeScoringConfigHash(parseScoringConfigCached(e.SCORING_CONFIG)),
			refusedLookups: 0,
		};
		const measuredAt = now - hours * 3600000;
		const registry = makeMockD1({
			[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'fake-d1-uuid', active: 1 }],
		});
		const tenant = makeMockD1({
			['SELECT result_json, scan_at FROM scans WHERE domain = ? ORDER BY scan_at DESC LIMIT 1']: [
				{ result_json: JSON.stringify(lastScanResult), scan_at: measuredAt }
			],
			['SELECT fingerprint FROM domains WHERE domain = ?']: [{ fingerprint: 'match' }]
		});

		e.TENANT_REGISTRY_DB = registry.db;
		e[TEST_TENANT_BINDING] = tenant.db;

		const fpSpy = vi.spyOn(dnsFingerprint, 'computeFingerprint').mockResolvedValue({
			kind: 'ok',
			domain: 'example.com',
			fingerprint: 'match',
			capturedAt: Date.now(),
			records: {}
		} as unknown as Awaited<ReturnType<typeof dnsFingerprint.computeFingerprint>>);

		const req = new Request('https://api.blackveil.local/internal/tenants/scan', {
			method: 'POST',
			headers: {
				'Authorization': `Bearer ${TEST_INTERNAL_KEY}`,
				'X-Tenant': TEST_TENANT_ID,
				'X-Tenant-Scope': TEST_TENANT_ID,
				'Content-Type': 'application/json',
			},
			body: JSON.stringify({ domains: ['example.com'] }),
		});

		const ctx = createExecutionContext();
		const res = await worker.fetch(req, e, ctx);
		await waitOnExecutionContext(ctx);

		expect(res.status).toBe(200);
		const body = await res.json() as { completed: number; cycle_id: string };
		expect(body.completed).toBe(1);

		const inserts = tenant.calls.filter(c => c.sql.includes('INSERT INTO scans'));
		expect(inserts).toHaveLength(1);
		expect(inserts[0]!.binds[8]).toBe(body.cycle_id);
		if (hours === 23) {
			expect(handleToolsCall).not.toHaveBeenCalled();
			expect(fpSpy).toHaveBeenCalled();
			expect(inserts[0]!.binds.slice(1, 5)).toEqual(['example.com', measuredAt, 95, 'A+']);
			expect(tenant.calls.find(c => c.sql.startsWith('UPDATE domains SET last_scanned_at'))?.binds[0]).toBe(measuredAt);
			expect(tenant.calls.find(c => c.sql.startsWith('INSERT INTO findings'))?.binds.slice(3, 7)).toEqual(['spf', 'low', 'spf_soft', '~all']);
		} else {
			expect(handleToolsCall).toHaveBeenCalledOnce();
			expect(vi.mocked(handleToolsCall).mock.calls[0]?.[2]).toMatchObject({ forceRefresh: true });
			expect(inserts[0]!.binds[2]).toBe(now);
		}
	});

	it('should perform full scan when force_refresh is true', async () => {
		const e = env as TestEnv;
		e.BV_MCP_TENANT_KEY = TEST_INTERNAL_KEY;
		e.REQUIRE_INTERNAL_AUTH = 'true';

		const registry = makeMockD1({
			[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'fake-d1-uuid', active: 1 }],
		});
		const tenant = makeMockD1();

		e.TENANT_REGISTRY_DB = registry.db;
		e[TEST_TENANT_BINDING] = tenant.db;

		vi.mocked(handleToolsCall).mockResolvedValue({ isError: false, result: {} } as unknown as Awaited<ReturnType<typeof handleToolsCall>>);

		const req = new Request('https://api.blackveil.local/internal/tenants/scan', {
			method: 'POST',
			headers: {
				'Authorization': `Bearer ${TEST_INTERNAL_KEY}`,
				'X-Tenant': TEST_TENANT_ID,
				'X-Tenant-Scope': TEST_TENANT_ID,
				'Content-Type': 'application/json',
			},
			body: JSON.stringify({ domains: ['example.com'], force_refresh: true }),
		});

		const ctx = createExecutionContext();
		const res = await worker.fetch(req, e, ctx);
		await waitOnExecutionContext(ctx);

		expect(res.status).toBe(200);
		expect(handleToolsCall).toHaveBeenCalled();
	});
});
