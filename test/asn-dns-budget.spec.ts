// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';
import { createDohResponse, servfailResponse, setupFetchMock, txtResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();
const domain = 'example.test';
const addresses = ['192.0.2.10', '192.0.2.20', '192.0.2.30'];
const first = '10.2.0.192.origin.asn.cymru.com';
const second = '20.2.0.192.origin.asn.cymru.com';
const third = '30.2.0.192.origin.asn.cymru.com';
const org = 'AS16509.asn.cymru.com';
const dns = { skipSecondaryConfirmation: true, retries: 0 };

afterEach(() => {
	vi.useRealTimers();
	restore();
});

/** Only the ASN resolver can be slow. Every other DNS source returns immediately. */
function mockDns(resolve: (name: string, signal: AbortSignal) => Response | Promise<Response>, ips = addresses) {
	const queries: string[] = [];
	globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
		const url = new URL(input instanceof Request ? input.url : input.toString());
		const name = url.searchParams.get('name') ?? '';
		if (url.searchParams.get('type') === 'A') {
			return createDohResponse(
				[{ name, type: 1 }],
				ips.map((data) => ({ name, type: 1, TTL: 60, data })),
			);
		}
		if (name.endsWith('.asn.cymru.com')) {
			queries.push(name);
			if (!init?.signal) throw new Error('Expected an abortable DNS request');
			return resolve(name, init.signal);
		}
		return createDohResponse([], []);
	});
	return queries;
}

function origin(name: string, asn = 16509): Response {
	return txtResponse(name, [`${asn} | 192.0.2.0/24 | NZ | test | 2020-01-01`]);
}

function untilAbort(signal: AbortSignal, aborted: () => void): Promise<Response> {
	return new Promise((_, reject) => {
		signal.addEventListener(
			'abort',
			() => {
				aborted();
				reject(signal.reason);
			},
			{ once: true },
		);
	});
}

describe('Cymru DNS budget', () => {
	it('aborts the in-flight query at a shared deadline, keeps measured ASNs and skips the remaining work', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		vi.useFakeTimers();
		const aborted = vi.fn();
		const reconBinding = { fetch: vi.fn() };
		const queries = mockDns(async (name, signal) => {
			if (name === first) {
				await new Promise((resolve) => setTimeout(resolve, 2_000));
				return origin(name);
			}
			if (name === org) return txtResponse(name, ['16509 | NZ | test | 2020-01-01 | Example']);
			return untilAbort(signal, aborted);
		});
		const pending = checkCymruAsn(domain, dns, { reconBinding });
		await vi.advanceTimersByTimeAsync(11_999);
		expect(queries).toEqual([first, org, second]);
		expect(aborted).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1);
		expect(aborted).toHaveBeenCalledOnce();
		const result = await pending;
		expect(queries).toEqual([first, org, second]);
		expect(reconBinding.fetch).not.toHaveBeenCalled();
		expect(result.partial).toBe(true);
		expect(result.findings.some((f) => f.metadata?.asn === 16509)).toBe(true);
		expect(result.findings.some((f) => f.metadata?.inconclusive === true)).toBe(true);
		expect(result.findings.some((f) => f.title.includes('No ASN data'))).toBe(false);
	});

	it('abstains when every origin is inconclusive, instead of claiming there are no ASN records', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		mockDns((name) => servfailResponse(name, 16));
		const result = await checkCymruAsn(domain, dns);
		expect(result).toMatchObject({ checkStatus: 'error', partial: true, passed: false, score: 0 });
		expect(result.findings.some((f) => f.title.includes('No ASN data'))).toBe(false);
	});

	it('keeps independent deadlines when two requests overlap and releases the timers', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		vi.useFakeTimers();
		const aborted = vi.fn();
		const queries = mockDns((_, signal) => untilAbort(signal, aborted));
		const earlier = checkCymruAsn(domain, dns);
		await vi.advanceTimersByTimeAsync(1_000);
		const later = checkCymruAsn(domain, dns);
		await vi.advanceTimersByTimeAsync(11_000);
		expect(aborted).toHaveBeenCalledOnce();
		expect(await earlier).toMatchObject({ checkStatus: 'error', partial: true });
		await vi.advanceTimersByTimeAsync(1_000);
		expect(aborted).toHaveBeenCalledTimes(2);
		expect(await later).toMatchObject({ checkStatus: 'error', partial: true });
		expect(queries).toEqual([first, first]);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('preserves the score and deduplicates organization lookups when all origins answer', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		vi.useFakeTimers();
		const queries = mockDns(
			(name) => (name === org ? txtResponse(name, ['16509 | NZ | test | 2020-01-01 | Example']) : origin(name)),
			[addresses[0], addresses[1], addresses[0]],
		);
		const result = await checkCymruAsn(domain, dns);
		expect(queries).toEqual([first, org, second]);
		expect(result).toMatchObject({ passed: true, score: 100 });
		expect(result.partial).not.toBe(true);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('bounds waiting for a shared query without cancelling or evicting its original owner', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		const { queryDns } = await import('../src/lib/dns');
		vi.useFakeTimers();
		const queryCache = new Map<string, ReturnType<typeof queryDns>>();
		let finish!: (response: Response) => void;
		const queries = mockDns(
			() =>
				new Promise<Response>((resolve) => {
					finish = resolve;
				}),
			[addresses[0]],
		);
		const shared = queryDns(first, 'TXT', false, { ...dns, queryCache });
		const settled = vi.fn();
		const pending = checkCymruAsn(domain, { ...dns, queryCache }).then(settled);
		await vi.advanceTimersByTimeAsync(12_000);
		expect(settled).toHaveBeenCalledWith(expect.objectContaining({ passed: false, partial: true, checkStatus: 'error' }));
		finish(origin(first));
		await pending;
		const response = await shared;
		expect(await queryDns(first, 'TXT', false, { ...dns, queryCache })).toBe(response);
		expect(queries).toEqual([first]);
	});

	it('cancels a secondary confirmation without interpreting the primary empty answer as final', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		vi.useFakeTimers();
		const aborted = vi.fn();
		let attempts = 0;
		const queries = mockDns((_, signal) => (++attempts === 1 ? createDohResponse([], []) : untilAbort(signal, aborted)));
		const pending = checkCymruAsn(domain, { confirmWithSecondaryOnEmpty: true });
		await vi.advanceTimersByTimeAsync(12_000);
		expect(aborted).toHaveBeenCalledOnce();
		expect(queries).toEqual([first, first]);
		expect(await pending).toMatchObject({ passed: false, partial: true, checkStatus: 'error' });
	});

	it('honours earlier caller cancellation during an organisation lookup without losing the origin', async () => {
		const { checkCymruAsn } = await import('../src/tools/check-cymru-asn');
		const caller = new AbortController();
		const aborted = vi.fn();
		const queries = mockDns((name, signal) => {
			if (name === first) return origin(name);
			const response = untilAbort(signal, aborted);
			caller.abort();
			return response;
		});
		const result = await checkCymruAsn(domain, { ...dns, signal: caller.signal });
		expect(queries).toEqual([first, org]);
		expect(aborted).toHaveBeenCalledOnce();
		expect(result.partial).toBe(true);
		expect(result.findings.some((f) => f.metadata?.asn === 16509)).toBe(true);
	});
});

describe('Supply chain attribution', () => {
	it('counts distinct addresses against the lookup cap so a duplicate cannot hide a later CDN', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const queries = mockDns((name) => origin(name, name === third ? 13335 : 16509), [addresses[0]!, ...addresses]);
		const result = await mapSupplyChain(domain, { dnsOptions: dns });
		expect(queries).toEqual([first, second, third]);
		expect(result.dependencies.some((dep) => dep.sources.includes('cdn'))).toBe(true);
		expect(result.dependencies.some((dep) => dep.sources.includes('hosting'))).toBe(false);
		expect(result.unmeasured).toBeUndefined();
	});

	it('withholds hosting when another distinct address remains beyond the lookup cap', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const queries = mockDns((name) => origin(name), [...addresses, addresses[1]!, '192.0.2.40']);
		const result = await mapSupplyChain(domain, { dnsOptions: dns });
		expect(queries).toEqual([first, second, third]);
		expect(result.unmeasured).toContainEqual({ source: 'asn', reason: 'inconclusive' });
		expect(result.dependencies.some((dep) => dep.sources.includes('hosting'))).toBe(false);
		expect(result.signals.some((signal) => signal.type === 'shared_hosting')).toBe(false);
	});

	it('allows a hosting inference when the only remaining records are duplicates', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const queries = mockDns((name) => origin(name), [...addresses, ...addresses]);
		const result = await mapSupplyChain(domain, { dnsOptions: dns });
		expect(queries).toEqual([first, second, third]);
		expect(result.unmeasured).toBeUndefined();
		expect(result.dependencies.some((dep) => dep.sources.includes('hosting'))).toBe(true);
	});

	it('uses the same distinct-address budget for the scan CDN fallback', async () => {
		const { detectCdnFromAsn } = await import('../src/lib/cdn-asn-detection');
		const queryTxt = vi.fn(async (name: string) => [name === third ? '13335 | example' : '16509 | example']);
		const result = await detectCdnFromAsn([addresses[0]!, ...addresses], { queryTxt });
		expect(queryTxt.mock.calls.map(([name]) => name)).toEqual([first, second, third]);
		expect(result?.asn).toBe(13335);
	});

	it('does not re-query an address to fall back to hosting, and a later CDN still takes precedence', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const hosts = mockDns((name) => origin(name), addresses.slice(0, 2));
		const hosted = await mapSupplyChain(domain, { dnsOptions: dns });
		expect(hosts).toEqual([first, second]);
		expect(hosted.dependencies.some((dep) => dep.sources.includes('hosting'))).toBe(true);
		expect(hosted.unmeasured).toBeUndefined();
		const cdns = mockDns((name) => origin(name, name === second ? 13335 : 16509));
		const fronted = await mapSupplyChain(domain, { dnsOptions: dns });
		expect(cdns).toEqual([first, second]);
		expect(fronted.dependencies.some((dep) => dep.sources.includes('hosting'))).toBe(false);
		expect(fronted.dependencies.some((dep) => dep.sources.includes('cdn'))).toBe(true);
	});

	it('bounds the parallel DNS phase as well as attribution and leaves an existing query with its owner', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const { queryDns } = await import('../src/lib/dns');
		vi.useFakeTimers();
		const queryCache = new Map<string, ReturnType<typeof queryDns>>();
		let release!: (response: Response) => void;
		const lookup = vi.fn(async (request: RequestInfo | URL) => {
			const url = new URL(request instanceof Request ? request.url : request.toString());
			if (url.searchParams.get('type') === 'NS')
				return new Promise<Response>((resolve) => {
					release = resolve;
				});
			if (url.searchParams.get('type') === 'TXT') return txtResponse(domain, ['v=spf1 include:_spf.example.test -all']);
			return createDohResponse([], []);
		});
		globalThis.fetch = lookup;
		const owner = queryDns(domain, 'NS', false, { ...dns, queryCache });
		const settled = vi.fn();
		const pending = mapSupplyChain(domain, { dnsOptions: { ...dns, queryCache } }).then(settled);
		await vi.advanceTimersByTimeAsync(12_000);
		const finishedInTime = settled.mock.calls.length;
		release(createDohResponse([], []));
		await pending;
		const answer = await owner;
		expect(finishedInTime).toBe(1);
		expect(settled.mock.calls[0][0].unmeasured).toContainEqual({ source: 'ns', reason: 'rejected' });
		expect(settled.mock.calls[0][0].unmeasured).not.toContainEqual(expect.objectContaining({ source: 'txt' }));
		expect(await queryDns(domain, 'NS', false, { ...dns, queryCache })).toBe(answer);
	});

	it('aborts stalled enrichment and withholds hosting if CDN attribution could not finish', async () => {
		const { mapSupplyChain, formatSupplyChain } = await import('../src/tools/map-supply-chain');
		vi.useFakeTimers();
		const aborted = vi.fn();
		const queries = mockDns((name, signal) => (name === first ? origin(name) : untilAbort(signal, aborted)));
		const pending = mapSupplyChain(domain, { dnsOptions: dns });
		await vi.advanceTimersByTimeAsync(12_000);
		expect(aborted).toHaveBeenCalledOnce();
		const result = await pending;
		expect(queries).toEqual([first, second]);
		expect(result.dependencies).toEqual([]);
		expect(result.unmeasured).toContainEqual({ source: 'asn', reason: 'rejected' });
		for (const mode of ['compact', 'full'] as const) {
			expect(formatSupplyChain(result, mode)).toMatch(/not measured: asn/i);
			expect(formatSupplyChain(result, mode)).not.toContain('No third-party dependencies detected');
		}
	});

	it('honours earlier caller cancellation and does not start another lookup', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const caller = new AbortController();
		const aborted = vi.fn();
		const queries = mockDns((_, signal) => {
			const response = untilAbort(signal, aborted);
			caller.abort();
			return response;
		});
		const result = await mapSupplyChain(domain, { dnsOptions: { ...dns, signal: caller.signal } });
		expect(queries).toEqual([first]);
		expect(aborted).toHaveBeenCalledOnce();
		expect(result.unmeasured).toContainEqual({ source: 'asn', reason: 'rejected' });
	});

	it('does not mistake a failed CDN lookup for evidence of a hosting-only dependency', async () => {
		const { mapSupplyChain } = await import('../src/tools/map-supply-chain');
		const queries = mockDns((name) => (name === second ? servfailResponse(name, 16) : origin(name)), addresses.slice(0, 2));
		const result = await mapSupplyChain(domain, { dnsOptions: dns });
		expect(queries).toEqual([first, second]);
		expect(result.unmeasured).toContainEqual({ source: 'asn', reason: 'inconclusive' });
		expect(result.dependencies).toEqual([]);
	});
});
