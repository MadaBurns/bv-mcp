// SPDX-License-Identifier: BUSL-1.1

/**
 * A tenant scan saves score, grade, stage, findings and what was not measured, so it must not
 * spend requests on the non-scoring web posture section. The scan_domain tool still returns it.
 * The real scan engine runs here over a mocked network; only D1 is faked.
 */

import { env } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from '../helpers/dns-mock';
import { IN_MEMORY_CACHE } from '../../src/lib/cache';
import { resetTenantResolverCache } from '../../src/tenants/tenant-resolver';

const { restore } = setupFetchMock();

const DOMAIN = 'example.com';

beforeEach(() => {
	resetTenantResolverCache();
	IN_MEMORY_CACHE.clear();
});
afterEach(() => {
	restore();
	resetTenantResolverCache();
	IN_MEMORY_CACHE.clear();
});

/** Every DNS name resolves to one public address; every web request is a plain 200. */
function installNetwork() {
	const requested: string[] = [];
	globalThis.fetch = vi.fn(async (input: string | URL | Request) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
		requested.push(url);
		if (url.includes('cloudflare-dns.com') || url.includes('dns.google')) {
			const query = new URL(url).searchParams;
			const name = query.get('name') ?? DOMAIN;
			const type = query.get('type');
			return createDohResponse([], type === 'A' || type === '1' ? [{ name, type: 1, TTL: 300, data: '93.184.216.34' }] : []);
		}
		return new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } });
	}) as unknown as typeof fetch;
	return requested;
}

/** Requests only the web posture section makes. */
function sectionRequests(requested: string[]): string[] {
	return requested.filter((url) => {
		const { hostname, pathname } = new URL(url);
		return url === `https://www.${DOMAIN}/` || hostname === 'hstspreload.org' || pathname === '/.well-known/security.txt';
	});
}

function fakeD1(row: (sql: string) => unknown): D1Database {
	const statement = (sql: string) => ({
		bind: () => statement(sql),
		first: async () => row(sql),
		all: async () => ({ results: [], success: true, meta: {} }),
		run: async () => ({ success: true, meta: { changes: 1 } }),
	});
	return {
		prepare: statement,
		batch: (statements: D1PreparedStatement[]) => Promise.all(statements.map((s) => s.run())),
	} as unknown as D1Database;
}

describe('web posture requests on the tenant scan path', () => {
	it('a queued scan requests nothing for the web posture section, and the scan_domain tool still returns it', async () => {
		const requested = installNetwork();
		const { processScanMessage } = await import('../../src/tenants/queue-consumer');
		const registry = fakeD1((sql) =>
			sql.includes('FROM sub_tenants') ? { id: 'tenant-1', super_tenant_id: 'super-1', d1_db_id: 'synthetic', active: 1 } : null,
		);
		const queueEnv = { ...env, SCAN_CACHE: undefined, TENANT_REGISTRY_DB: registry, TENANT_DB_TENANT_1: fakeD1(() => null) };
		const message = { cycle_id: 'cycle-1', sub_tenant_id: 'tenant-1', domain: DOMAIN, force_refresh: true };

		expect(await processScanMessage(message, 1, queueEnv, { waitUntil: () => undefined })).toBe('ack');
		// Positive control: the scan ran and probed the web host for its scored checks.
		expect(requested.some((url) => url.startsWith(`https://${DOMAIN}`))).toBe(true);
		expect(sectionRequests(requested)).toEqual([]);

		requested.length = 0;
		const { handleToolsCall } = await import('../../src/handlers/tools');
		const result = await handleToolsCall({ name: 'scan_domain', arguments: { domain: DOMAIN, force_refresh: true } });
		expect(result.isError).toBeFalsy();
		expect(result.structuredContent).toHaveProperty('webPosture');
		expect(sectionRequests(requested).length).toBeGreaterThan(0);
	}, 30_000);
});
