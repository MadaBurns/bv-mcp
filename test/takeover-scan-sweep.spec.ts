// SPDX-License-Identifier: BUSL-1.1

/**
 * The stale-alias sweep over a large certificate-index list: inside `scan_domain` it uses the scan's
 * shared DNS pool and finishes within its time budget, and a name the resolver cannot answer for is
 * reported as not checked.
 */

import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse, servfailResponse, httpResponse } from './helpers/dns-mock';
import { IN_MEMORY_CACHE } from '../src/lib/cache';

const { restore } = setupFetchMock();
beforeEach(() => IN_MEMORY_CACHE.clear());
afterEach(() => restore());

function certstreamFor(domain: string): { fetch: typeof fetch } {
	const subdomains = Array.from({ length: 100 }, (_, i) => `h${i}.${domain}`);
	return { fetch: vi.fn(async () => new Response(JSON.stringify({ subdomains }))) as unknown as typeof fetch };
}

/** `answer` decides each CNAME lookup; every other lookup is an immediate empty answer. */
function mockDns(answer: (name: string) => Promise<Response>) {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		if (url.hostname !== 'cloudflare-dns.com') return Promise.resolve(httpResponse('OK'));
		const name = url.searchParams.get('name') ?? '';
		return url.searchParams.get('type') === 'CNAME' ? answer(name) : Promise.resolve(createDohResponse([], []));
	});
}

describe('subdomain takeover sweep of 115 names', () => {
	it('finishes inside its scan budget when each lookup is slow', async () => {
		const domain = 'slow-resolver.example.net';
		let active = 0;
		let peak = 0;
		mockDns(async (name) => {
			if (!name.endsWith(`.${domain}`)) return createDohResponse([], []);
			peak = Math.max(peak, ++active);
			await new Promise((resolve) => setTimeout(resolve, 200));
			active--;
			return createDohResponse([{ name, type: 5 }], []);
		});

		const { scanDomain } = await import('../src/tools/scan-domain');
		// 115 names at 200ms: about 4s six at a time, about 2s on the shared pool of 12. The
		// per-check timeout does not charge time spent queueing for that pool.
		const result = await scanDomain(domain, undefined, {
			forceRefresh: true,
			perCheckTimeoutMs: 1_750,
			scanTimeoutMs: 12_000,
			certstream: certstreamFor(domain),
		});

		const takeover = result.checks.find((c) => c.category === 'subdomain_takeover');
		expect(takeover?.checkStatus).toBeUndefined();
		expect(peak).toBeGreaterThan(6);
		expect(takeover?.findings[0]?.metadata?.sweptCount).toBe(115);
	}, 20_000);

	it('reports a name that answers SERVFAIL as not checked', async () => {
		const domain = 'servfail.example.net';
		mockDns(async (name) => (name === `h7.${domain}` ? servfailResponse(name, 5) : createDohResponse([{ name, type: 5 }], [])));

		const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
		const result = await checkSubdomainTakeover(domain, undefined, { certstream: certstreamFor(domain) });

		expect(result.partial).toBe(true);
		const note = result.findings.find((f) => f.metadata?.reason === 'names_not_checked');
		expect(note?.title).toBe('1 of 115 names were not checked');
		expect(result.findings.some((f) => f.title.includes('among 114 of 115 names'))).toBe(true);
	});
});
