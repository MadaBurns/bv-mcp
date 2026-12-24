import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type DohResponse, DnsQueryError, queryDns, RecordType } from '../src/lib/dns';
import { setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => {
	restore();
});

describe('dns transport helpers', () => {
	it('retries once after a transient 5xx response', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce({
				ok: false,
				status: 503,
			} as unknown as Response)
			.mockResolvedValueOnce({
				ok: true,
				status: 200,
				json: () =>
					Promise.resolve({
						Status: 0,
						TC: false,
						RD: true,
						RA: true,
						AD: false,
						CD: false,
						Question: [{ name: 'example.com', type: RecordType.A }],
						Answer: [{ name: 'example.com', type: RecordType.A, TTL: 300, data: '192.0.2.1' }],
					}),
			} as unknown as Response);

		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const response = await queryDns('example.com', 'A', false, { retries: 1, confirmWithSecondaryOnEmpty: false });

		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(response.Answer?.[0]?.data).toBe('192.0.2.1');
	});

	it('passes cf edge cache options to fetch in queryDns', async () => {
		const fetchMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: () =>
				Promise.resolve({
					Status: 0,
					TC: false,
					RD: true,
					RA: true,
					AD: false,
					CD: false,
					Question: [{ name: 'example.com', type: RecordType.A }],
					Answer: [{ name: 'example.com', type: RecordType.A, TTL: 300, data: '192.0.2.1' }],
				}),
		} as unknown as Response);

		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		await queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: false });

		expect(fetchMock).toHaveBeenCalledTimes(1);
		const callArgs = fetchMock.mock.calls[0];
		expect(callArgs[1]).toHaveProperty('cf');
		expect(callArgs[1].cf).toEqual({ cacheTtl: 300, cacheEverything: true });
		expect(callArgs[1].redirect).toBe('manual');
	});

	it('rejects and cancels an oversized DoH response', async () => {
		const cancelled = vi.fn();
		const fetchMock = vi.fn().mockResolvedValue(
			new Response(new ReadableStream<Uint8Array>({ cancel: cancelled }), {
				status: 200,
				headers: { 'content-length': String(512 * 1024 + 1) },
			}),
		);
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		await expect(queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: false })).rejects.toMatchObject({
			message: 'Invalid DoH response format',
		});
		expect(cancelled).toHaveBeenCalledOnce();
	});

	it('adds delay between retry attempts (jitter)', async () => {
		const start = Date.now();
		const fetchMock = vi
			.fn()
			.mockRejectedValueOnce(new Error('network fail'))
			.mockResolvedValueOnce({
				ok: true,
				status: 200,
				json: () =>
					Promise.resolve({
						Status: 0,
						Question: [{ name: 'example.com', type: RecordType.A }],
						Answer: [{ name: 'example.com', type: RecordType.A, TTL: 300, data: '192.0.2.1' }],
					}),
			} as unknown as Response);

		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		await queryDns('example.com', 'A', false, { retries: 1, confirmWithSecondaryOnEmpty: false });
		const elapsed = Date.now() - start;

		expect(fetchMock).toHaveBeenCalledTimes(2);
		// Should have at least some delay (base 100ms * 1 attempt = 100ms minimum)
		expect(elapsed).toBeGreaterThanOrEqual(50);
	});

	it('throws a timeout error after the final abort', async () => {
		globalThis.fetch = vi
			.fn()
			.mockRejectedValue(new DOMException('The operation was aborted.', 'AbortError')) as unknown as typeof globalThis.fetch;

		await expect(queryDns('example.com', 'TXT', false, { retries: 0, timeoutMs: 5 })).rejects.toMatchObject({
			message: 'DNS query timed out after 5ms',
			domain: 'example.com',
			recordType: 'TXT',
		} satisfies Partial<DnsQueryError>);
	});
});

describe('queryDns cache', () => {
	const makeDohResponse = (domain = 'example.com', type = RecordType.TXT): DohResponse => ({
		Status: 0,
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [{ name: domain, type }],
		Answer: [{ name: domain, type, TTL: 300, data: '"v=spf1 -all"' }],
	});

	it('cache hit returns same response without calling fetch', async () => {
		const cached = makeDohResponse();
		const queryCache = new Map<string, Promise<DohResponse>>([['example.com:TXT:false', Promise.resolve(cached)]]);

		const fetchMock = vi.fn();
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, { queryCache, retries: 0, confirmWithSecondaryOnEmpty: false });

		expect(fetchMock).not.toHaveBeenCalled();
		expect(result).toBe(cached);
	});

	it('concurrent queries coalesce into one fetch', async () => {
		const dohResponse = makeDohResponse();
		const fetchMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: () => Promise.resolve(dohResponse),
		} as unknown as Response);

		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const queryCache = new Map<string, Promise<DohResponse>>();
		const [r1, r2] = await Promise.all([
			queryDns('example.com', 'TXT', false, { queryCache, retries: 0, confirmWithSecondaryOnEmpty: false }),
			queryDns('example.com', 'TXT', false, { queryCache, retries: 0, confirmWithSecondaryOnEmpty: false }),
		]);

		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(r1).toBe(r2);
	});

	it('no caching when queryCache not provided', async () => {
		const dohResponse = makeDohResponse();
		const fetchMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: () => Promise.resolve(dohResponse),
		} as unknown as Response);

		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		await queryDns('example.com', 'TXT', false, { retries: 0, confirmWithSecondaryOnEmpty: false });
		await queryDns('example.com', 'TXT', false, { retries: 0, confirmWithSecondaryOnEmpty: false });

		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('failed queries evicted from cache', async () => {
		const dohResponse = makeDohResponse();
		const fetchMock = vi
			.fn()
			.mockRejectedValueOnce(new DOMException('The operation was aborted.', 'AbortError'))
			.mockResolvedValueOnce({
				ok: true,
				status: 200,
				json: () => Promise.resolve(dohResponse),
			} as unknown as Response);

		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const queryCache = new Map<string, Promise<DohResponse>>();
		const cacheKey = 'example.com:TXT:false';

		await expect(queryDns('example.com', 'TXT', false, { queryCache, retries: 0, timeoutMs: 5 })).rejects.toThrow();

		// Allow microtask for .catch() eviction to run
		await new Promise((r) => setTimeout(r, 0));
		expect(queryCache.has(cacheKey)).toBe(false);

		const result = await queryDns('example.com', 'TXT', false, { queryCache, retries: 0, confirmWithSecondaryOnEmpty: false });
		expect(result).toEqual(dohResponse);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});
});

describe('secondary DoH resolver (bv-dns)', () => {
	const emptyCloudflareResponse: DohResponse = {
		Status: 0,
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [{ name: 'example.com', type: RecordType.TXT }],
		// No Answer — triggers secondary confirmation
	};

	const bvDnsResponse: DohResponse = {
		Status: 0,
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [{ name: 'example.com', type: RecordType.TXT }],
		Answer: [{ name: 'example.com', type: RecordType.TXT, TTL: 300, data: '"v=spf1 -all"' }],
	};

	const googleResponse: DohResponse = {
		Status: 0,
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [{ name: 'example.com', type: RecordType.TXT }],
		Answer: [{ name: 'example.com', type: RecordType.TXT, TTL: 300, data: '"v=spf1 ~all"' }],
	};

	it('uses bv-dns as secondary when Cloudflare returns empty and secondaryDoh is configured', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(bvDnsResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('dns.google')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'test-token' },
		});

		expect(result.Answer).toHaveLength(1);
		expect(result.Answer![0].data).toBe('"v=spf1 -all"');
		// Cloudflare + bv-dns + Google (parallel) = 3 calls
		expect(fetchMock).toHaveBeenCalledTimes(3);
		const bvDnsCall = fetchMock.mock.calls.find((c: unknown[]) => (c[0] as string).includes('secondary-doh.test'));
		expect(bvDnsCall).toBeDefined();
	});

	it('sends X-BV-Token header when token is provided', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(bvDnsResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'my-secret' },
		});

		const bvDnsCall = fetchMock.mock.calls.find((c: unknown[]) => (c[0] as string).includes('secondary-doh.test'));
		expect(bvDnsCall).toBeDefined();
		expect(bvDnsCall![1].headers).toHaveProperty('X-BV-Token', 'my-secret');
	});

	it('falls through to Google when bv-dns also returns empty', async () => {
		const emptyBvDns: DohResponse = { ...emptyCloudflareResponse };

		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyBvDns),
				} as unknown as Response);
			}
			if (urlStr.includes('dns.google')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query' },
		});

		// Should get Google's response since bv-dns was also empty
		expect(result.Answer).toHaveLength(1);
		expect(result.Answer![0].data).toBe('"v=spf1 ~all"');
		// Cloudflare + bv-dns + Google = 3 calls
		expect(fetchMock).toHaveBeenCalledTimes(3);
	});

	it('falls through to Google when bv-dns times out or errors', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.reject(new Error('connection refused'));
			}
			if (urlStr.includes('dns.google')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'test' },
		});

		// Should fall through to Google
		expect(result.Answer).toHaveLength(1);
		expect(result.Answer![0].data).toBe('"v=spf1 ~all"');
		expect(fetchMock).toHaveBeenCalledTimes(3);
	});

	it('does not call bv-dns when secondaryDoh is not configured (existing behavior)', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('dns.google')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			// No secondaryDoh configured
		});

		// Should go straight to Google, no bv-dns call
		expect(result.Answer).toHaveLength(1);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const urls = fetchMock.mock.calls.map((c: unknown[]) => c[0] as string);
		expect(urls.some((u: string) => u.includes('secondary-doh.test'))).toBe(false);
	});

	it('skips all secondary calls when skipSecondaryConfirmation is true', async () => {
		const fetchMock = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: () => Promise.resolve(emptyCloudflareResponse),
		} as unknown as Response);
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			skipSecondaryConfirmation: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'test' },
		});

		// Only Cloudflare called, no secondary
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(result.Answer).toBeUndefined();
	});

	it('races bv-dns and Google in parallel when both configured', async () => {
		const callOrder: string[] = [];

		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				callOrder.push('cloudflare');
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				callOrder.push('bv-dns');
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(bvDnsResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('dns.google')) {
				callOrder.push('google');
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'test' },
		});

		// Both bv-dns and Google should have been called (parallel)
		expect(callOrder).toContain('bv-dns');
		expect(callOrder).toContain('google');
		// Should return one of the secondary results with typed answers
		expect(result.Answer).toBeDefined();
		expect(result.Answer!.length).toBeGreaterThan(0);
		// All 3 resolvers should have been called
		expect(fetchMock).toHaveBeenCalledTimes(3);
	});

	it('returns result when bv-dns succeeds and Google fails in parallel', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(bvDnsResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('dns.google')) {
				return Promise.reject(new Error('Google timeout'));
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'test' },
		});

		expect(result.Answer).toBeDefined();
		expect(result.Answer![0].data).toBe('"v=spf1 -all"'); // bv-dns result
	});

	it('returns Google result when bv-dns fails in parallel', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.reject(new Error('bv-dns timeout'));
			}
			if (urlStr.includes('dns.google')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'test' },
		});

		expect(result.Answer).toBeDefined();
		expect(result.Answer![0].data).toBe('"v=spf1 ~all"'); // Google result
	});

	// The likeliest real-world misconfiguration once the secondary is activated:
	// BV_DOH_TOKEN drifts from BLACKVEIL_DOH_TOKEN on the resolver host, so every
	// bv-dns call answers 401. That must degrade to exactly the pre-activation
	// behaviour (Google's answer), never to an empty/failed result.
	it('returns Google result when bv-dns rejects the token with 401', async () => {
		const fetchMock = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			if (urlStr.includes('cloudflare-dns.com')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(emptyCloudflareResponse),
				} as unknown as Response);
			}
			if (urlStr.includes('secondary-doh.test')) {
				return Promise.resolve({
					ok: false,
					status: 401,
					json: () => Promise.reject(new Error('should not be read on non-2xx')),
				} as unknown as Response);
			}
			if (urlStr.includes('dns.google')) {
				return Promise.resolve({
					ok: true,
					status: 200,
					json: () => Promise.resolve(googleResponse),
				} as unknown as Response);
			}
			return Promise.reject(new Error(`unexpected URL: ${urlStr}`));
		});
		globalThis.fetch = fetchMock as unknown as typeof globalThis.fetch;

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query', token: 'wrong-token' },
		});

		expect(result.Answer).toBeDefined();
		expect(result.Answer![0].data).toBe('"v=spf1 ~all"'); // Google result, unaffected by the 401
		expect(fetchMock).toHaveBeenCalledTimes(3);
	});
});

describe('fetchDohOutcome', () => {
	const savedFetch = globalThis.fetch;
	afterEach(() => {
		globalThis.fetch = savedFetch;
		vi.restoreAllMocks();
	});

	it('returns ok with response on 200 with answers', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: async () => ({
				Status: 0,
				Answer: [{ name: 'example.com', type: 16, TTL: 300, data: '"v=spf1 -all"' }],
			}),
		}) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const outcome = await fetchDohOutcome('https://cloudflare-dns.com/dns-query?name=example.com&type=TXT', 3000);
		expect(outcome.kind).toBe('ok');
		if (outcome.kind === 'ok') expect(outcome.response.Answer?.length).toBe(1);
	});

	it('returns ok with empty Answer on 200 with no answers (NXDOMAIN-style)', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: async () => ({ Status: 0, Answer: [] }),
		}) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const outcome = await fetchDohOutcome('https://cloudflare-dns.com/dns-query?name=example.com&type=TXT', 3000);
		expect(outcome.kind).toBe('ok');
		if (outcome.kind === 'ok') expect(outcome.response.Answer?.length ?? 0).toBe(0);
	});

	it('returns error with reason=timeout on AbortSignal timeout', async () => {
		globalThis.fetch = vi.fn().mockImplementation(() => {
			const err = new DOMException('The operation was aborted.', 'TimeoutError');
			return Promise.reject(err);
		}) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const outcome = await fetchDohOutcome('https://cloudflare-dns.com/dns-query?name=example.com&type=TXT', 50);
		expect(outcome.kind).toBe('error');
		if (outcome.kind === 'error') expect(outcome.reason).toBe('timeout');
	});

	it('returns error with reason=network on generic fetch rejection', async () => {
		globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('failed to fetch')) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const outcome = await fetchDohOutcome('https://cloudflare-dns.com/dns-query?name=example.com&type=TXT', 3000);
		expect(outcome.kind).toBe('error');
		if (outcome.kind === 'error') expect(outcome.reason).toBe('network');
	});

	it('returns error with reason=http on non-2xx response', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue({ ok: false, status: 502, json: async () => ({}) }) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const outcome = await fetchDohOutcome('https://cloudflare-dns.com/dns-query?name=example.com&type=TXT', 3000);
		expect(outcome.kind).toBe('error');
		if (outcome.kind === 'error') expect(outcome.reason).toBe('http');
	});

	it('never logs a configured secondary resolver URL or its secret path', async () => {
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		globalThis.fetch = vi.fn().mockResolvedValue(new Response(null, { status: 502 })) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const secretUrl = 'https://secret-resolver.example/private/token-path?name=example.com&type=TXT';

		await fetchDohOutcome(secretUrl, 3000);

		const emitted = logSpy.mock.calls.flat().join(' ');
		expect(emitted).toContain('configured_secondary');
		expect(emitted).not.toContain('secret-resolver.example');
		expect(emitted).not.toContain('private/token-path');
	});

	it('returns error with reason=parse on schema-invalid body', async () => {
		globalThis.fetch = vi.fn().mockResolvedValue({
			ok: true,
			status: 200,
			json: async () => ({ notADohResponse: true }),
		}) as unknown as typeof fetch;
		const { fetchDohOutcome } = await import('../src/lib/dns-transport');
		const outcome = await fetchDohOutcome('https://cloudflare-dns.com/dns-query?name=example.com&type=TXT', 3000);
		expect(outcome.kind).toBe('error');
		if (outcome.kind === 'error') expect(outcome.reason).toBe('parse');
	});

	it('toNullable maps ok → response, error → null', async () => {
		const { toNullable } = await import('../src/lib/dns-types');
		expect(toNullable({ kind: 'ok', response: { Status: 0 } as never })).not.toBeNull();
		expect(toNullable({ kind: 'error', reason: 'timeout' })).toBeNull();
	});
});

describe('confirmWithSecondaryResolvers', () => {
	const savedFetch = globalThis.fetch;
	afterEach(() => {
		globalThis.fetch = savedFetch;
		vi.restoreAllMocks();
	});

	it('returns { kind: "unconfirmed" } when all secondary resolvers fail', async () => {
		globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('net')) as unknown as typeof fetch;
		const transport = await import('../src/lib/dns-transport');
		const result = await transport.confirmWithSecondaryResolvers('example.com', 'TXT', false, 2000);
		expect((result as { kind?: string }).kind).toBe('unconfirmed');
	});

	it('does not edge-cache secondary (fallback) confirmations', async () => {
		const calls: Array<{ url: string; init: RequestInit & { cf?: unknown } }> = [];
		globalThis.fetch = vi.fn().mockImplementation(async (url: string, init: RequestInit & { cf?: unknown }) => {
			calls.push({ url: String(url), init });
			return { ok: true, status: 200, json: async () => ({ Status: 0, Answer: [] }) };
		}) as unknown as typeof fetch;
		const transport = await import('../src/lib/dns-transport');
		await transport.confirmWithSecondaryResolvers('example.com', 'TXT', false, 2000);
		// The secondary is the rare fallback used precisely when the primary missed;
		// edge-caching its responses risks persisting a transient empty (#199).
		const googleCall = calls.find((c) => c.url.includes('dns.google'));
		expect(googleCall, 'expected a Google secondary fetch').toBeDefined();
		expect(googleCall!.init?.cf).toBeUndefined();
	});

	it('returns a DohResponse when at least one secondary succeeds', async () => {
		let calls = 0;
		globalThis.fetch = vi.fn().mockImplementation(async () => {
			calls += 1;
			if (calls === 1) throw new TypeError('bv-dns down');
			return {
				ok: true,
				status: 200,
				json: async () => ({ Status: 0, Answer: [] }),
			};
		}) as unknown as typeof fetch;
		const transport = await import('../src/lib/dns-transport');
		// bv-dns (call 1) throws; Google (call 2) returns a valid empty response — still a DohResponse, not unconfirmed
		const result = await transport.confirmWithSecondaryResolvers('example.com', 'TXT', false, 2000, undefined, {
			secondaryDoh: { url: 'https://bv-dns.test/dns-query' },
		});
		expect((result as { kind?: string }).kind).not.toBe('unconfirmed');
	});
});

/**
 * The empty-result confirmation REPLACES the primary response wholesale, rcode included.
 * Both a NOERROR-with-no-answers and a SERVFAIL arrive as HTTP 200 with an empty answer
 * set, so the swap is invisible in the data — only `Status` says which of them measured
 * anything. Without these guards a secondary that could not answer silently converts a
 * caller's real "no such record" measurement into an abstention.
 */
describe('secondary confirmation preserves rcode conclusiveness', () => {
	const emptyResponse = (status: number): unknown => ({
		Status: status,
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [{ name: 'example.com', type: RecordType.TXT }],
	});

	function mockResolvers(primaryStatus: number, secondaryStatus: number, googleStatus: number): void {
		globalThis.fetch = vi.fn().mockImplementation((url: string | URL | Request) => {
			const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url;
			const status = urlStr.includes('cloudflare-dns.com') ? primaryStatus : urlStr.includes('dns.google') ? googleStatus : secondaryStatus;
			return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(emptyResponse(status)) } as unknown as Response);
		}) as unknown as typeof globalThis.fetch;
	}

	it('keeps a conclusive primary NOERROR when every secondary returns SERVFAIL', async () => {
		mockResolvers(0, 2, 2);

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query' },
		});

		// A measured absence, NOT an abstention: the primary concluded and no secondary did.
		expect(result.Status).toBe(0);
	});

	it('prefers a secondary that concluded over one that returned REFUSED', async () => {
		// bv-dns REFUSED, Google NOERROR-empty: the answer sets are identical, the rcodes are not.
		mockResolvers(0, 5, 0);

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query' },
		});

		expect(result.Status).toBe(0);
	});

	it('still lets a conclusive secondary correct an inconclusive primary', async () => {
		// The direction this confirmation path exists for: the primary could not answer,
		// a secondary could, so the secondary's conclusion wins.
		mockResolvers(2, 0, 0);

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query' },
		});

		expect(result.Status).toBe(0);
	});

	it('surfaces SERVFAIL when neither the primary nor any secondary concluded', async () => {
		mockResolvers(2, 2, 2);

		const result = await queryDns('example.com', 'TXT', false, {
			retries: 0,
			confirmWithSecondaryOnEmpty: true,
			secondaryDoh: { endpoint: 'https://secondary-doh.test/dns-query' },
		});

		expect(result.Status).toBe(2);
	});
});

describe('primary DoH failure instrumentation (SQ-209)', () => {
	const savedFetch = globalThis.fetch;
	afterEach(() => {
		globalThis.fetch = savedFetch;
		vi.restoreAllMocks();
	});

	const okBody = {
		Status: 0,
		TC: false,
		RD: true,
		RA: true,
		AD: false,
		CD: false,
		Question: [{ name: 'example.com', type: RecordType.A }],
		Answer: [{ name: 'example.com', type: RecordType.A, TTL: 300, data: '192.0.2.1' }],
	};
	const emptyBody = { ...okBody, Answer: [] };
	const freshTally = () => ({ attempts: 0, http5xx: 0, network: 0, timeout: 0 });

	function logged(spy: { mock: { calls: unknown[][] } }): string {
		return spy.mock.calls.flat().join(' ');
	}

	it('counts a synthetic primary 5xx and logs resolver, status class, attempt and errorKind (positive control)', async () => {
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		globalThis.fetch = vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 503 }))
			.mockResolvedValueOnce(Response.json(okBody)) as unknown as typeof fetch;
		const tally = freshTally();

		const response = await queryDns('example.com', 'A', false, {
			retries: 1,
			confirmWithSecondaryOnEmpty: false,
			primaryFailureTally: tally,
		});

		expect(response.Answer?.[0]?.data).toBe('192.0.2.1');
		expect(tally).toEqual({ attempts: 2, http5xx: 1, network: 0, timeout: 0 });
		const out = logged(logSpy);
		expect(out).toContain('DNS primary resolver failure');
		expect(out).toContain('"resolver":"cloudflare"');
		expect(out).toContain('"statusClass":"5xx"');
		expect(out).toContain('"attempt":0');
		expect(out).toContain('"errorKind":"http_5xx"');
		expect(out).toContain('"recordType":"A"');
		// No query name beyond the record type.
		expect(out).not.toContain('example.com');
	});

	it('counts a non-timeout network error as `network`', async () => {
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('network down')) as unknown as typeof fetch;
		const tally = freshTally();

		await expect(
			queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: false, primaryFailureTally: tally }),
		).rejects.toBeInstanceOf(DnsQueryError);

		expect(tally).toEqual({ attempts: 1, http5xx: 0, network: 1, timeout: 0 });
		expect(logged(logSpy)).toContain('"errorKind":"network"');
	});

	it('counts a per-fetch timeout as `timeout`', async () => {
		vi.spyOn(console, 'log').mockImplementation(() => undefined);
		globalThis.fetch = vi.fn().mockRejectedValue(new DOMException('timed out', 'TimeoutError')) as unknown as typeof fetch;
		const tally = freshTally();

		await expect(
			queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: false, primaryFailureTally: tally }),
		).rejects.toBeInstanceOf(DnsQueryError);

		expect(tally).toEqual({ attempts: 1, http5xx: 0, network: 0, timeout: 1 });
	});

	it('does not count or log a clean answer, a 4xx, or a caller abort as a primary failure', async () => {
		const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
		const tally = freshTally();

		globalThis.fetch = vi.fn().mockResolvedValue(Response.json(okBody)) as unknown as typeof fetch;
		await queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: false, primaryFailureTally: tally });

		globalThis.fetch = vi.fn().mockResolvedValue(new Response(null, { status: 404 })) as unknown as typeof fetch;
		await expect(
			queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: false, primaryFailureTally: tally }),
		).rejects.toBeInstanceOf(DnsQueryError);

		const controller = new AbortController();
		controller.abort();
		await expect(
			queryDns('example.com', 'A', false, {
				retries: 0,
				confirmWithSecondaryOnEmpty: false,
				primaryFailureTally: tally,
				signal: controller.signal,
			}),
		).rejects.toBeInstanceOf(DnsQueryError);

		expect(tally).toEqual({ attempts: 2, http5xx: 0, network: 0, timeout: 0 });
		expect(logged(logSpy)).not.toContain('DNS primary resolver failure');
	});

	describe('a primary lookup refused with HTTP 429', () => {
		const refusal = (retryAfter?: string) =>
			new Response(null, { status: 429, ...(retryAfter === undefined ? {} : { headers: { 'Retry-After': retryAfter } }) });
		const baseOpts = { retries: 1, confirmWithSecondaryOnEmpty: false };

		beforeEach(() => {
			vi.spyOn(console, 'log').mockImplementation(() => undefined);
		});
		afterEach(() => {
			vi.useRealTimers();
		});

		it('is asked again and gives the same answer as a lookup that was never refused', async () => {
			globalThis.fetch = vi.fn().mockResolvedValue(Response.json(okBody)) as unknown as typeof fetch;
			const unrefused = await queryDns('example.com', 'A', false, baseOpts);

			const fetchMock = vi.fn().mockResolvedValueOnce(refusal()).mockResolvedValueOnce(Response.json(okBody));
			globalThis.fetch = fetchMock as unknown as typeof fetch;
			const tally = freshTally();
			const response = await queryDns('example.com', 'A', false, { ...baseOpts, primaryFailureTally: tally });

			expect(response).toEqual(unrefused);
			expect(tally).toEqual({ attempts: 2, http5xx: 0, network: 0, timeout: 0, http429: 1, refusedLookups: 0 });
			// The refusal may be stored at the edge, so the second try must not be served from there.
			expect(fetchMock.mock.calls[0][1].cf).toBeDefined();
			expect(fetchMock.mock.calls[1][1].cf).toBeUndefined();
		});

		it('counts every refused attempt and one refused lookup when the refusal lasts', async () => {
			const logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
			globalThis.fetch = vi.fn().mockImplementation(async () => refusal()) as unknown as typeof fetch;
			const tally = freshTally();

			await expect(queryDns('example.com', 'A', false, { ...baseOpts, primaryFailureTally: tally })).rejects.toMatchObject({
				name: 'DnsQueryError',
				status: 429,
			});

			expect(tally).toEqual({ attempts: 2, http5xx: 0, network: 0, timeout: 0, http429: 2, refusedLookups: 1 });
			expect(logged(logSpy)).toContain('"errorKind":"http_429"');
			expect(logged(logSpy)).toContain('"statusClass":"4xx"');
		});

		it('still counts the lookup as refused when the second try fails another way', async () => {
			globalThis.fetch = vi
				.fn()
				.mockResolvedValueOnce(refusal())
				.mockResolvedValueOnce(new Response(null, { status: 503 })) as unknown as typeof fetch;
			const tally = freshTally();

			await expect(queryDns('example.com', 'A', false, { ...baseOpts, primaryFailureTally: tally })).rejects.toBeInstanceOf(DnsQueryError);

			expect(tally).toEqual({ attempts: 2, http5xx: 1, network: 0, timeout: 0, http429: 1, refusedLookups: 1 });
		});

		it.each([
			{ label: 'no Retry-After', retryAfter: undefined, notBefore: 249, by: 300 },
			{ label: 'Retry-After: 0', retryAfter: '0', notBefore: 249, by: 300 },
			{ label: 'an unreadable Retry-After', retryAfter: 'soon', notBefore: 249, by: 300 },
			{ label: 'a Retry-After above the cap', retryAfter: '3600', notBefore: 999, by: 1050 },
			{ label: 'a Retry-After date above the cap', retryAfter: 'Fri, 01 Jan 2100 00:00:00 GMT', notBefore: 999, by: 1050 },
		])('waits between $notBefore and $by ms for $label', async ({ retryAfter, notBefore, by }) => {
			vi.useFakeTimers();
			const fetchMock = vi.fn().mockResolvedValueOnce(refusal(retryAfter)).mockResolvedValueOnce(Response.json(okBody));
			globalThis.fetch = fetchMock as unknown as typeof fetch;

			const pending = queryDns('example.com', 'A', false, baseOpts);
			await vi.advanceTimersByTimeAsync(notBefore);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			await vi.advanceTimersByTimeAsync(by - notBefore);
			expect(fetchMock).toHaveBeenCalledTimes(2);
			expect((await pending).Answer?.[0]?.data).toBe('192.0.2.1');
		});

		it('ends the wait and does not ask again when the caller aborts', async () => {
			vi.useFakeTimers();
			const fetchMock = vi.fn().mockImplementation(async () => refusal('3600'));
			globalThis.fetch = fetchMock as unknown as typeof fetch;
			const controller = new AbortController();
			const tally = freshTally();

			const pending = queryDns('example.com', 'A', false, { ...baseOpts, signal: controller.signal, primaryFailureTally: tally });
			const rejected = expect(pending).rejects.toThrow('aborted by caller');
			await vi.advanceTimersByTimeAsync(100);
			controller.abort();
			// No further time passes: the abort itself must end the wait.
			await rejected;

			await vi.advanceTimersByTimeAsync(5_000);
			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(tally).toMatchObject({ attempts: 1, http429: 1, refusedLookups: 1 });
		});

		it.each([400, 403, 404])('leaves HTTP %i as it was: one attempt, not counted', async (status) => {
			const fetchMock = vi.fn().mockImplementation(async () => new Response(null, { status }));
			globalThis.fetch = fetchMock as unknown as typeof fetch;
			const tally = freshTally();

			await expect(queryDns('example.com', 'A', false, { ...baseOpts, primaryFailureTally: tally })).rejects.toMatchObject({ status });

			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(tally).toEqual({ attempts: 1, http5xx: 0, network: 0, timeout: 0 });
		});
	});

	it('does not count a SECONDARY resolver 5xx as a primary failure', async () => {
		vi.spyOn(console, 'log').mockImplementation(() => undefined);
		globalThis.fetch = vi.fn().mockImplementation(async (url: string) => {
			return String(url).includes('dns.google') ? new Response(null, { status: 503 }) : Response.json(emptyBody);
		}) as unknown as typeof fetch;
		const tally = freshTally();

		await queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: true, primaryFailureTally: tally });

		expect(tally).toEqual({ attempts: 1, http5xx: 0, network: 0, timeout: 0 });
	});

	it('leaves the query path unchanged: without a tally a 5xx still retries and resolves identically', async () => {
		vi.spyOn(console, 'log').mockImplementation(() => undefined);
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(new Response(null, { status: 502 }))
			.mockResolvedValueOnce(Response.json(okBody));
		globalThis.fetch = fetchMock as unknown as typeof fetch;

		const response = await queryDns('example.com', 'A', false, { retries: 1, confirmWithSecondaryOnEmpty: false });

		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(response.Answer?.[0]?.data).toBe('192.0.2.1');
	});

	// SQ-265 (found by SQ-209): the empty-answer secondary confirmation must carry cd=1 from a
	// checkingDisabled primary query, otherwise a validating secondary "confirms" (and replaces,
	// and caches under ':cd1') an answer the caller asked not to validate.
	it('threads cd=1 into the secondary confirmation of a checkingDisabled primary query', async () => {
		vi.spyOn(console, 'log').mockImplementation(() => undefined);
		const urls: string[] = [];
		globalThis.fetch = vi.fn().mockImplementation(async (url: string) => {
			urls.push(String(url));
			return Response.json(emptyBody);
		}) as unknown as typeof fetch;

		await queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: true, checkingDisabled: true });

		const primaryUrl = urls.find((u) => !u.includes('dns.google'));
		const googleUrl = urls.find((u) => u.includes('dns.google'));
		expect(primaryUrl, 'primary fetch').toContain('cd=1');
		expect(googleUrl, 'secondary fetch').toBeDefined();
		expect(googleUrl).toContain('cd=1');
	});

	it('does not add cd=1 to the secondary confirmation when checkingDisabled is unset', async () => {
		vi.spyOn(console, 'log').mockImplementation(() => undefined);
		const urls: string[] = [];
		globalThis.fetch = vi.fn().mockImplementation(async (url: string) => {
			urls.push(String(url));
			return Response.json(emptyBody);
		}) as unknown as typeof fetch;

		await queryDns('example.com', 'A', false, { retries: 0, confirmWithSecondaryOnEmpty: true });

		const googleUrl = urls.find((u) => u.includes('dns.google'));
		expect(googleUrl, 'secondary fetch').toBeDefined();
		expect(googleUrl).not.toContain('cd=1');
	});
});
