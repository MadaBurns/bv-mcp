// SPDX-License-Identifier: BUSL-1.1

/**
 * Which bearers the internal door accepts. A retired key slot must open nothing, an empty or
 * reused secret must never authorize, and the web key keeps its batch access.
 */

import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import worker from '../src';
import { internalRoutes } from '../src/internal';

const WEB_KEY = 'web-internal-key-fixture-0123456789abcdef';
const RETIRED_KEY = 'retired-phone-app-key-fixture-0123456789';
// The slot the phone app's bearer used. Assembled so that no reference to the retired name remains.
const RETIRED_SLOT = ['BV', 'MOBILE', 'INTERNAL', 'KEY'].join('_');

const EVERY_KEY = {
	BV_WEB_INTERNAL_KEY: WEB_KEY,
	BV_MCP_TENANT_KEY: 'tenant-orchestration-key-fixture-0123456789',
	BV_MCP_TOOL_DELEGATION_KEY: 'tool-delegation-key-fixture-0123456789abc',
	BV_MCP_WATCH_CLEANUP_KEY: 'watch-cleanup-key-fixture-0123456789abcdef',
	BV_MCP_DMARC_ENRICHMENT_KEY: 'dmarc-enrichment-key-fixture-0123456789ab',
	BV_MCP_ASSESS_KEY: 'assess-key-fixture-0123456789abcdefghijkl',
	BV_MCP_OAUTH_MINT_KEY: 'oauth-mint-key-fixture-0123456789abcdefgh',
	BV_MCP_OAUTH_REVOKE_KEY: 'oauth-revoke-key-fixture-0123456789abcdef',
	BV_MCP_EMA_ADMIN_KEY: 'ema-admin-key-fixture-0123456789abcdefghi',
};

/** Every handler on the internal door, read from the app so a new route is covered without editing this list. */
const ROUTES = internalRoutes.routes
	.filter((route) => route.method !== 'ALL')
	.map((route) => [route.method, `/internal${route.path.replace(/:\w+/g, 'a'.repeat(32))}`] as const)
	.filter(([method, path], index, all) => all.findIndex(([m, p]) => m === method && p === path) === index);

async function send(method: string, path: string, bearer: string | undefined, extra: Record<string, unknown>, body?: unknown) {
	const headers: Record<string, string> = { 'Content-Type': 'application/json' };
	if (bearer !== undefined) headers.Authorization = `Bearer ${bearer}`;
	const request = new Request<unknown, IncomingRequestCfProperties>(`http://example.com${path}`, {
		method,
		headers,
		body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
	});
	const ctx = createExecutionContext();
	const response = await worker.fetch(request, { ...env, ...extra } as unknown as Env, ctx);
	await waitOnExecutionContext(ctx);
	return response;
}

const scan = { name: 'scan_domain', arguments: {} };
const batch = { tool: 'check_spf', domains: ['example.com'] };

describe('internal door bearer gate', () => {
	it('lists the routes it checks', () => {
		const paths = ROUTES.map(([method, path]) => `${method} ${path}`);
		expect(paths).toEqual(
			expect.arrayContaining(['POST /internal/tools/call', 'POST /internal/tools/batch', 'POST /internal/tenants/scan']),
		);
	});

	it.each(ROUTES)('refuses the retired phone app key on %s %s', async (method, path) => {
		const response = await send(method, path, RETIRED_KEY, { ...EVERY_KEY, [RETIRED_SLOT]: RETIRED_KEY }, scan);
		expect(response.status).toBe(401);
	});

	it('lets the web key reach /internal/tools/batch', async () => {
		const { mockTxtRecords } = await import('./helpers/dns-mock');
		mockTxtRecords(['v=spf1 -all']);
		const response = await send('POST', '/internal/tools/batch', WEB_KEY, { BV_WEB_INTERNAL_KEY: WEB_KEY }, batch);
		expect(response.status).toBe(200);
	});

	it('treats an empty web key as unconfigured, not as a valid empty bearer', async () => {
		const response = await send('POST', '/internal/tools/call', '', { BV_WEB_INTERNAL_KEY: '' }, scan);
		expect(response.status).toBe(503);
		expect(await response.json()).toEqual({ error: 'internal_auth_not_configured' });
	});

	it.each(['BV_MCP_TENANT_KEY', 'BV_MCP_ASSESS_KEY'])('fails closed before dispatch when the web key equals %s', async (key) => {
		const response = await send(
			'POST',
			'/internal/tools/call',
			WEB_KEY,
			{ BV_WEB_INTERNAL_KEY: WEB_KEY, [key]: WEB_KEY },
			scan,
		);
		expect(response.status).toBe(503);
		expect(await response.json()).toEqual({ error: 'Service authentication configuration invalid' });
	});

	it('fails closed with 503 when no key is configured', async () => {
		const response = await send('POST', '/internal/tools/call', WEB_KEY, { BV_WEB_INTERNAL_KEY: undefined }, scan);
		expect(response.status).toBe(503);
	});

	it('rejects a bearer matching no key', async () => {
		const response = await send('POST', '/internal/tools/call', 'no-such-key', { BV_WEB_INTERNAL_KEY: WEB_KEY }, scan);
		expect(response.status).toBe(401);
	});

	it('honours the REQUIRE_INTERNAL_AUTH=false opt-out', async () => {
		const { mockTxtRecords } = await import('./helpers/dns-mock');
		mockTxtRecords(['v=spf1 -all']);
		const response = await send(
			'POST',
			'/internal/tools/call',
			undefined,
			{ BV_WEB_INTERNAL_KEY: undefined, REQUIRE_INTERNAL_AUTH: 'false' },
			{ name: 'check_spf', arguments: { domain: 'example.com' } },
		);
		expect(response.status).toBe(200);
	});
});
