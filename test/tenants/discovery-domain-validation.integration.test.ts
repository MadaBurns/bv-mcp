// SPDX-License-Identifier: BUSL-1.1

/**
 * FINDING #8 (P3): the `/internal/tenants/discover` route's `auto_import` path
 * upserts candidate domains and accepts `seed_domains` WITHOUT the route-level
 * `validateDomain` / `sanitizeDomain` (SSRF / blocklist) checks that `/portfolio`
 * and `/scan` apply. These tests assert:
 *   (a) an invalid / SSRF seed_domain is rejected at route entry
 *   (b) an invalid / SSRF candidate domain is never persisted by auto_import
 */

import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import worker from '../../src';
import { resetTenantResolverCache } from '../../src/tenants/tenant-resolver';
import * as discovery from '../../src/tools/discover-brand-domains';

const TEST_INTERNAL_KEY = 'tenant-orchestrator-internal-key';
const TEST_TENANT_ID = 'tenant-1';
const TEST_TENANT_BINDING = 'TENANT_DB_TENANT_1';
const REGISTRY_LOOKUP_SQL = 'SELECT id, super_tenant_id, d1_db_id, routing_mode, active FROM sub_tenants WHERE id = ? LIMIT 1';

type TestEnv = typeof env & {
	BV_MCP_TENANT_KEY?: string;
	REQUIRE_INTERNAL_AUTH?: string;
	TENANT_REGISTRY_DB?: D1Database;
	[k: string]: unknown;
};

function makeMockD1(rowsBySql: Record<string, unknown[]> = {}, failWrites = 0) {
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
					if (sql.includes('INSERT INTO domains') && failWrites-- > 0) throw new Error('D1 unavailable');
					calls.push({ sql, binds });
					return { success: true, meta: {} } as unknown as D1Response;
				},
			};
			return stmt as unknown as D1PreparedStatement;
		},
	} as unknown as D1Database;
	return { db, calls };
}

function buildEnv(failWrites = 0) {
	const registry = makeMockD1({
		[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'fake-d1-uuid', active: 1 }],
	});
	const tenant = makeMockD1({}, failWrites);
	const customEnv = {
		...env,
		BV_MCP_TENANT_KEY: TEST_INTERNAL_KEY,
		REQUIRE_INTERNAL_AUTH: 'true',
		TENANT_REGISTRY_DB: registry.db,
		[TEST_TENANT_BINDING]: tenant.db,
	} as TestEnv;
	return { customEnv, tenantCalls: tenant.calls, registryCalls: registry.calls };
}

function makeReq(body: unknown): Request {
	return new Request('https://api.blackveil.local/internal/tenants/discover', {
		method: 'POST',
		headers: {
			Authorization: `Bearer ${TEST_INTERNAL_KEY}`,
			'X-Tenant': TEST_TENANT_ID,
			'X-Tenant-Scope': TEST_TENANT_ID,
			'Content-Type': 'application/json',
		},
		body: JSON.stringify(body),
	});
}

async function send(req: Request, customEnv: TestEnv): Promise<Response> {
	const ctx = createExecutionContext();
	const res = await worker.fetch(req, customEnv, ctx);
	await waitOnExecutionContext(ctx);
	return res;
}

describe('FINDING #8: /discover domain validation', () => {
	beforeEach(() => {
		resetTenantResolverCache();
		vi.restoreAllMocks();
	});

	it('rejects an SSRF / invalid seed_domain at route entry with 400', async () => {
		const { customEnv } = buildEnv();
		// 127.0.0.1 is an IP literal — validateDomain rejects IP addresses (SSRF guard).
		const res = await send(makeReq({ seed_domains: ['127.0.0.1'] }), customEnv);
		expect(res.status).toBe(400);
		const body = (await res.json()) as { error: string };
		expect(body.error).toMatch(/Invalid domain/);
	});

	it('does not persist an invalid / SSRF candidate domain via auto_import', async () => {
		const { customEnv, tenantCalls } = buildEnv();
		// discoverBrandDomains yields a high-confidence candidate that is an IP literal
		// (would be an SSRF target if blindly upserted).
		vi.spyOn(discovery, 'discoverBrandDomains').mockResolvedValue({
			findings: [{ metadata: { candidate: '169.254.169.254', combinedConfidence: 0.99, signals: ['app_links'] } }],
		} as unknown as Awaited<ReturnType<typeof discovery.discoverBrandDomains>>);

		const res = await send(makeReq({ seed_domains: ['example.com'], auto_import: true }), customEnv);
		expect(res.status).toBe(200);
		const body = (await res.json()) as { imported: number };
		expect(body.imported).toBe(0);

		// The malicious candidate must never reach an INSERT INTO domains upsert.
		const upsertWithBad = tenantCalls.find(
			(c) => c.sql.includes('INSERT INTO domains') && c.binds[0] === '169.254.169.254',
		);
		expect(upsertWithBad).toBeUndefined();
	});

	it('drops an invalid / SSRF DB-read seed (watch=1) and only discovers valid ones', async () => {
		// FINDING #4: when seed_domains is omitted, seeds are read from the tenant DB
		// (SELECT domain FROM domains WHERE watch=1). Those DB-read seeds must clear
		// the same validateDomain/sanitizeDomain gate as the other two paths — an
		// invalid/SSRF seed is dropped (skipped), never handed to discoverBrandDomains.
		const registry = makeMockD1({
			[REGISTRY_LOOKUP_SQL]: [{ id: TEST_TENANT_ID, super_tenant_id: 'super-tenant-1', d1_db_id: 'fake-d1-uuid', active: 1 }],
		});
		const tenant = makeMockD1({
			'SELECT domain FROM domains WHERE watch = 1 AND source <> \'discovery\' LIMIT 10': [{ domain: '169.254.169.254' }, { domain: 'good.com' }],
		});
		const customEnv = {
			...env,
			BV_MCP_TENANT_KEY: TEST_INTERNAL_KEY,
			REQUIRE_INTERNAL_AUTH: 'true',
			TENANT_REGISTRY_DB: registry.db,
			[TEST_TENANT_BINDING]: tenant.db,
		} as TestEnv;

		const spy = vi
			.spyOn(discovery, 'discoverBrandDomains')
			.mockResolvedValue({ findings: [] } as unknown as Awaited<ReturnType<typeof discovery.discoverBrandDomains>>);

		// No seed_domains → DB-read path.
		const res = await send(makeReq({}), customEnv);
		expect(res.status).toBe(200);
		const body = (await res.json()) as { seeds: number };
		// Only the valid seed survives the validation gate.
		expect(body.seeds).toBe(1);

		const calledDomains = spy.mock.calls.map((call) => call[0]);
		expect(calledDomains).toContain('good.com');
		expect(calledDomains).not.toContain('169.254.169.254');
	});

	it('retains discovery results and surfaces a failed auto-import', async () => {
		const { customEnv, registryCalls } = buildEnv(1);
		vi.spyOn(discovery, 'discoverBrandDomains').mockResolvedValue({
			findings: [{ metadata: { candidate: 'candidate.example.com', combinedConfidence: 0.95, signals: ['app_links'] } }],
		} as unknown as Awaited<ReturnType<typeof discovery.discoverBrandDomains>>);
		const res = await send(makeReq({ seed_domains: ['example.com'], auto_import: true }), customEnv);
		expect(await res.json()).toMatchObject({ imported: 0, imports_failed: 1, candidates: [expect.anything()] });
		expect(registryCalls.find((c) => c.sql.includes('audit_events'))?.binds).toContain('error');
	});

	it('still imports a valid high-confidence candidate (no regression)', async () => {
		const { customEnv, tenantCalls } = buildEnv();
		vi.spyOn(discovery, 'discoverBrandDomains').mockResolvedValue({
			findings: [{ metadata: { candidate: 'candidate.com', combinedConfidence: 0.95, signals: ['app_links'] } }],
		} as unknown as Awaited<ReturnType<typeof discovery.discoverBrandDomains>>);

		const res = await send(makeReq({ seed_domains: ['example.com'], auto_import: true }), customEnv);
		expect(res.status).toBe(200);
		const body = (await res.json()) as { imported: number };
		expect(body.imported).toBe(1);
		const upsert = tenantCalls.find((c) => c.sql.includes('INSERT INTO domains') && c.binds[0] === 'candidate.com');
		expect(upsert).toBeDefined();
	});

	it('does not import a candidate that only its own records tie to the brand', async () => {
		const { customEnv, tenantCalls } = buildEnv();
		// The candidate's owner can copy a DKIM key or point at the brand's nameservers.
		vi.spyOn(discovery, 'discoverBrandDomains').mockResolvedValue({
			findings: [{ metadata: { candidate: 'copycat.com', combinedConfidence: 0.99, signals: ['dkim_key_reuse', 'ns'] } }],
		} as unknown as Awaited<ReturnType<typeof discovery.discoverBrandDomains>>);

		const res = await send(makeReq({ seed_domains: ['example.com'], auto_import: true }), customEnv);
		expect(res.status).toBe(200);
		const body = (await res.json()) as { imported: number; candidates: Array<{ domain: string }> };
		expect(body.candidates.map((c) => c.domain)).toEqual(['copycat.com']);
		expect(body.imported).toBe(0);
		expect(tenantCalls.some((c) => c.sql.includes('INSERT INTO domains'))).toBe(false);
	});

	it.each([
		['missing', 0],
		['confirmed', 1],
	])('imports a DMARC report address only when the domain confirms it too (%s)', async (externalAuthorization, imported) => {
		const { customEnv } = buildEnv();
		vi.spyOn(discovery, 'discoverBrandDomains').mockResolvedValue({
			findings: [
				{
					metadata: {
						candidate: 'candidate.com',
						combinedConfidence: 0.97,
						signals: ['dkim_key_reuse', 'dmarc_rua'],
						evidenceObservations: [{ signal: 'dmarc_rua', metadata: { classification: 'related', externalAuthorization } }],
					},
				},
			],
		} as unknown as Awaited<ReturnType<typeof discovery.discoverBrandDomains>>);
		const res = await send(makeReq({ seed_domains: ['example.com'], auto_import: true }), customEnv);
		expect(res.status).toBe(200);
		expect(((await res.json()) as { imported: number }).imported).toBe(imported);
	});

	it('keeps the brand-published signal when another seed scored the candidate higher', async () => {
		const { customEnv } = buildEnv();
		const finding = (combinedConfidence: number, signals: string[]) =>
			({ findings: [{ metadata: { candidate: 'candidate.com', combinedConfidence, signals } }] }) as unknown as Awaited<
				ReturnType<typeof discovery.discoverBrandDomains>
			>;
		vi.spyOn(discovery, 'discoverBrandDomains')
			.mockResolvedValueOnce(finding(0.9, ['app_links']))
			.mockResolvedValueOnce(finding(0.95, ['ns']));

		const res = await send(makeReq({ seed_domains: ['example.com', 'example.net'], auto_import: true }), customEnv);
		const body = (await res.json()) as { imported: number; candidates: Array<{ signals: string[] }> };
		expect(body.imported).toBe(1);
		expect(body.candidates[0].signals).toEqual(['app_links', 'ns']);
	});
});
