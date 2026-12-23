// SPDX-License-Identifier: BUSL-1.1
/**
 * The realtime threat feed is withdrawn from the public catalog while its lookup
 * route is unserved. The internal path still runs it, and it is the only tool
 * that calls that route.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { createDohResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => {
	restore();
	vi.restoreAllMocks();
	IN_MEMORY_CACHE.clear();
});

function failingRecon(status: number) {
	return { fetch: vi.fn(async () => new Response('{}', { status })) };
}

/** One address for the apex, a Cymru answer for it, and nothing else. */
function mockDns() {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name') ?? '';
		const type = url.searchParams.get('type') ?? '';
		if (name === 'example.com' && (type === 'A' || type === '1')) {
			return Promise.resolve(createDohResponse([{ name, type: 1 }], [{ name, type: 1, TTL: 3600, data: '93.184.216.34' }]));
		}
		if (name.endsWith('asn.cymru.com')) {
			const data = name.startsWith('AS')
				? '"15169 | US | arin | 2007-03-19 | EXAMPLE, US"'
				: '"15169 | 93.184.216.0/24 | US | arin | 2007-03-19"';
			return Promise.resolve(createDohResponse([{ name, type: 16 }], [{ name, type: 16, TTL: 300, data }]));
		}
		return Promise.resolve(createDohResponse([], []));
	});
}

describe('check_realtime_threat_feed withdrawal', () => {
	it('is not listed publicly and has no free daily limit', async () => {
		const { handleToolsList } = await import('../src/handlers/tools');
		const { freeToolDailyLimit, isInternalOnlyTool } = await import('../src/lib/config');
		const { SERVER_INSTRUCTIONS } = await import('../src/mcp/server-instructions');

		expect(isInternalOnlyTool('check_realtime_threat_feed')).toBe(true);
		expect(freeToolDailyLimit('check_realtime_threat_feed')).toBeUndefined();
		expect(handleToolsList().tools.map((t) => t.name)).not.toContain('check_realtime_threat_feed');
		expect(SERVER_INSTRUCTIONS).not.toContain('check_realtime_threat_feed');
	});

	it.each([404, 503])('internal path: a %i from the feed reads as unavailable, is partial and is not cached', async (status) => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const reconBinding = failingRecon(status);
		const call = () =>
			handleToolsCall({ name: 'check_realtime_threat_feed', arguments: { domain: 'example.com' } }, undefined, {
				reconBinding,
				reconAuthToken: 'tok',
			});

		const first = await call();
		await call();

		expect(first.structuredContent).toMatchObject({ partial: true, checkStatus: 'error', passed: false });
		expect(JSON.stringify(first)).toContain('Realtime threat feed unavailable');
		expect(reconBinding.fetch).toHaveBeenCalledTimes(2);
	});

	it.each(['cymru_asn', 'check_fast_flux', 'check_lookalikes'])(
		'%s reports its own measurements and never calls the feed route',
		async (name) => {
			mockDns();
			const { handleToolsCall } = await import('../src/handlers/tools');
			const reconBinding = failingRecon(404);

			const result = await handleToolsCall({ name, arguments: { domain: 'example.com' } }, undefined, {
				reconBinding,
				reconAuthToken: 'tok',
			});

			expect(result.isError).not.toBe(true);
			expect((result.structuredContent as { findings: unknown[] }).findings.length).toBeGreaterThan(0);
			expect(reconBinding.fetch).not.toHaveBeenCalled();
		},
		30_000,
	);
});
