// SPDX-License-Identifier: BUSL-1.1

/**
 * The free stale-alias check sweeps names from the owned certificate index (capped at 100) in
 * addition to the 15 built-in ones, and its clean headline says how many names it checked and
 * from where.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';
import { fetchTakeoverNamesFromCtIndex, TAKEOVER_CT_NAME_CAP } from '../src/lib/takeover-names';

const { restore } = setupFetchMock();
afterEach(() => restore());

const DOMAIN = 'widgets.example';
const STALE = 'app-svc.uat.widgets.example';
const TARGET = 'demo-app-uat.azurewebsites.net';

function certstreamReturning(body: unknown, status = 200): { fetch: typeof fetch } {
	return { fetch: vi.fn(async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch };
}

function mockDns(opts: { cnames?: Record<string, string>; resolves?: string[] } = {}) {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
		const name = decodeURIComponent(url.match(/name=([^&]+)/)?.[1] ?? 'unknown');
		const isCname = url.includes('type=CNAME') || url.includes('type=5');
		if (isCname) {
			const target = opts.cnames?.[name];
			return Promise.resolve(
				target
					? createDohResponse([{ name, type: 5 }], [{ name, type: 5, TTL: 300, data: `${target}.` }])
					: createDohResponse([{ name, type: 5 }], []),
			);
		}
		if (opts.resolves?.includes(name)) {
			return Promise.resolve(createDohResponse([{ name, type: 1 }], [{ name, type: 1, TTL: 300, data: '203.0.113.7' }]));
		}
		return Promise.resolve(createDohResponse([{ name, type: 1 }], []));
	});
}

async function run(options: Record<string, unknown>) {
	const { checkSubdomainTakeover } = await import('../src/tools/check-subdomain-takeover');
	return checkSubdomainTakeover(DOMAIN, undefined, options);
}

describe('fetchTakeoverNamesFromCtIndex', () => {
	it('reports unbound when the index is not bound', async () => {
		expect(await fetchTakeoverNamesFromCtIndex(DOMAIN, undefined, undefined)).toEqual({ sample: null, fallback: 'unbound' });
	});

	it('keeps only hosts under the domain: no wildcards, no apex, no other apexes', async () => {
		const certstream = certstreamReturning({
			subdomains: ['*.widgets.example', DOMAIN, 'a.widgets.example', 'A.widgets.example', 'evil.example.com', 'notwidgets.example'],
		});
		const { sample } = await fetchTakeoverNamesFromCtIndex(DOMAIN, certstream, 'tok');
		expect(sample?.names).toEqual(['a.widgets.example']);
	});

	it('caps the sample at 100 names and reports how many were available', async () => {
		const subdomains = Array.from({ length: 250 }, (_, i) => `h${i}.${DOMAIN}`);
		const { sample } = await fetchTakeoverNamesFromCtIndex(DOMAIN, certstreamReturning({ subdomains }), undefined);
		expect(sample?.names).toHaveLength(TAKEOVER_CT_NAME_CAP);
		expect(sample?.available).toBe(250);
	});

	it('sends the caller header and bearer to the index', async () => {
		const certstream = certstreamReturning({ subdomains: [`a.${DOMAIN}`] });
		await fetchTakeoverNamesFromCtIndex(DOMAIN, certstream, 'tok');
		const [, init] = (certstream.fetch as ReturnType<typeof vi.fn>).mock.calls[0] as [string, RequestInit];
		expect(init.headers).toMatchObject({ 'X-BV-Caller': 'bv-mcp', Authorization: 'Bearer tok' });
	});

	it.each([
		['an error status', { subdomains: ['a.widgets.example'] }, 503, 'failed'],
		['an error body', { error: 'down', subdomains: ['a.widgets.example'] }, 200, 'failed'],
		['the wrong shape', { subdomains: 'a.widgets.example' }, 200, 'failed'],
		['no usable name', { subdomains: ['*.widgets.example'] }, 200, 'empty'],
	])('falls back for %s', async (_label, body, status, reason) => {
		expect(await fetchTakeoverNamesFromCtIndex(DOMAIN, certstreamReturning(body, status), undefined)).toEqual({ sample: null, fallback: reason });
	});

	it('falls back as failed when the index request throws', async () => {
		const certstream = { fetch: vi.fn(async () => Promise.reject(new Error('boom'))) as unknown as typeof fetch };
		expect(await fetchTakeoverNamesFromCtIndex(DOMAIN, certstream, undefined)).toEqual({ sample: null, fallback: 'failed' });
	});

	it('falls back as failed when the body is not valid JSON', async () => {
		const certstream = { fetch: vi.fn(async () => new Response('<html>not json', { status: 200 })) as unknown as typeof fetch };
		expect(await fetchTakeoverNamesFromCtIndex(DOMAIN, certstream, undefined)).toEqual({ sample: null, fallback: 'failed' });
	});

	it('gives the index 2.5 s, then falls back as failed when it has not answered', async () => {
		const timeoutSpy = vi.spyOn(AbortSignal, 'timeout').mockReturnValue(AbortSignal.abort());
		try {
			const certstream = {
				fetch: vi.fn(
					(_url: string, init?: RequestInit) =>
						new Promise<Response>((_resolve, reject) => {
							if (init?.signal?.aborted) reject(new DOMException('timed out', 'TimeoutError'));
						}),
				) as unknown as typeof fetch,
			};
			expect(await fetchTakeoverNamesFromCtIndex(DOMAIN, certstream, undefined)).toEqual({ sample: null, fallback: 'failed' });
			expect(timeoutSpy).toHaveBeenCalledWith(2_500);
		} finally {
			timeoutSpy.mockRestore();
		}
	});
});

describe('checkSubdomainTakeover with the certificate index', () => {
	it('reports the Azure alias that only the index knows about', async () => {
		mockDns({ cnames: { [STALE]: TARGET } });
		const result = await run({ certstream: certstreamReturning({ subdomains: [STALE, `www.${DOMAIN}`] }) });
		const high = result.findings.find((f) => f.severity === 'high');
		expect(high).toBeDefined();
		expect(high!.title).toContain(STALE);
		expect(high!.title).toContain(TARGET);
		expect(result.verdict).toBe('findings');
	});

	it('the clean headline states how many names were checked and from where', async () => {
		mockDns();
		const result = await run({ certstream: certstreamReturning({ subdomains: [`a.${DOMAIN}`, `b.${DOMAIN}`] }) });
		const clean = result.findings[0];
		expect(clean.title).toBe('No dangling aliases among 17 names (our certificate index plus the built-in list)');
		expect(clean.metadata?.sweepSource).toBe('ct-index');
		expect(clean.metadata?.sweptCount).toBe(17);
		expect(clean.metadata?.ctIndexAvailable).toBe(2);
		expect(clean.metadata).not.toHaveProperty('ctIndexFallback');
		expect(result.verdict).toBe('clean');
	});

	it('counts a discovered www once, not twice', async () => {
		mockDns();
		const result = await run({ certstream: certstreamReturning({ subdomains: [`www.${DOMAIN}`, `x.${DOMAIN}`] }) });
		expect(result.findings[0].metadata?.sweptCount).toBe(16);
	});

	it('an unanswered index falls back to the built-in names and the headline says so', async () => {
		mockDns();
		const result = await run({ certstream: certstreamReturning({ error: 'down' }, 503) });
		expect(result.findings[0].title).toBe('No dangling aliases among 15 names (built-in list)');
		expect(result.findings[0].metadata?.sweepSource).toBe('builtin');
		expect(result.findings[0].metadata?.ctIndexFallback).toBe('failed');
		expect(result.findings[0].metadata).not.toHaveProperty('ctIndexAvailable');
	});

	it('an index that answered with only built-in names still records how many it held', async () => {
		mockDns();
		const result = await run({ certstream: certstreamReturning({ subdomains: [`www.${DOMAIN}`, `mail.${DOMAIN}`] }) });
		const clean = result.findings[0];
		expect(clean.metadata?.sweepSource).toBe('builtin');
		expect(clean.metadata?.sweptCount).toBe(15);
		expect(clean.metadata?.ctIndexAvailable).toBe(2);
		expect(clean.metadata).not.toHaveProperty('ctIndexFallback');
	});

	it('a capped sample records how many names the index held in total', async () => {
		mockDns();
		const subdomains = Array.from({ length: 250 }, (_, i) => `h${i}.${DOMAIN}`);
		const result = await run({ certstream: certstreamReturning({ subdomains }) });
		expect(result.findings[0].metadata?.ctIndexAvailable).toBe(250);
		expect(result.findings[0].metadata?.sweptCount).toBeLessThanOrEqual(115);
	});

	it('an unbound index and an empty index each say why the built-in names alone were swept', async () => {
		mockDns();
		const unbound = await run({});
		expect(unbound.findings[0].metadata?.ctIndexFallback).toBe('unbound');
		const empty = await run({ certstream: certstreamReturning({ subdomains: [] }) });
		expect(empty.findings[0].metadata?.ctIndexFallback).toBe('empty');
	});

	it('an explicit subdomain list wins and the index is not consulted', async () => {
		mockDns();
		const certstream = certstreamReturning({ subdomains: [`a.${DOMAIN}`] });
		const result = await run({ certstream, subdomains: [`only.${DOMAIN}`] });
		expect(certstream.fetch).not.toHaveBeenCalled();
		expect(result.findings[0].title).toBe('No dangling aliases among 1 names (caller-supplied list)');
	});

	it('a sweep where every probe fails is not assessed, with no count claimed', async () => {
		globalThis.fetch = vi.fn().mockRejectedValue(new Error('network down'));
		const result = await run({ certstream: certstreamReturning({ subdomains: [`a.${DOMAIN}`] }) });
		expect(result.verdict).toBe('not_assessed');
		expect(result.findings.some((f) => f.title.startsWith('No dangling aliases'))).toBe(false);
	});
});
