// SPDX-License-Identifier: BUSL-1.1
import { describe, it, expect, vi } from 'vitest';
import { disposeUnreadResponseBody, readTextResponseCappedDetailed } from '../src/lib/response-body';
import { setupFetchMock } from './helpers/dns-mock';

// Import the actual tools (unmocked)
import { discoverBrandDomains } from '../src/tools/discover-brand-domains';
import { CERTSPOTTER_TIMEOUT_MS, CT_SOURCE_TIMEOUT_MS, DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS, discoverSubdomains } from '../src/tools/discover-subdomains';
import { checkShadowDomains } from '../src/tools/check-shadow-domains';

const corpus = {
	seed: "blackveilsecurity.com",
	groundTruth: {
		brandDomains: [
			{ domain: "blackveil.nz", signals: ["ns"] },
			{ domain: "blackveil.io", signals: ["ns"] }
		],
		shadowVariants: [
			{ domain: "blackveilsecurity.net", expectedSeverity: "info" },
			{ domain: "blackveilsecurity.org", expectedSeverity: "info" }
		]
	}
};

describe('Certificate transparency integration', () => {
	// Set VITE_LIVE_CRT_SH=1 for a strict live check against the same response the tool consumed.
	const live = import.meta.env.VITE_LIVE_CRT_SH === '1';
	// The data probe validates fresh crt.sh responses after a simulated CertSpotter failure.
	const transientStatuses = new Set([502, 503, 504]);
	const maxLiveRequests = 6;
	let liveRequests = 0;
	const probeOptions = {
		timeout: live ? 65_000 : 30_000,
		retry: live
			? {
					// A sustained gateway outage can outlast several 30s retries.
					// Spread the remaining request budget over up to five minutes.
					count: maxLiveRequests - 1,
					delay: 60_000,
					condition: (error: { name?: string }) => error.name === 'TransientCrtShError' && liveRequests < maxLiveRequests,
				}
			: 0,
	};
	it(`returns the in-scope names in the ${live ? 'live' : 'fixture'} crt.sh response`, probeOptions, async ({ task }) => {
		if (live) {
			if (!task.result?.retryCount) liveRequests = 0;
			const fetchLive = globalThis.fetch.bind(globalThis);
			const request: typeof fetch = async (input, init) => {
				if (++liveRequests > maxLiveRequests) throw new Error('Live crt.sh probe exhausted its request budget');
				return fetchLive(input, init);
			};
			return checkFreshCrtShResponse(corpus.seed, request);
		}
		await checkCrtSh(
			'example.test',
			async () =>
				Response.json([
					{ name_value: 'API.example.test\n*.example.test\nexample.test\nother.invalid', issuer_name: 'CN=Example CA' },
					{ name_value: 'api.example.test\nwww.example.test\nnotexample.test', issuer_name: 'CN=Example CA' },
				]),
			new Set(['api.example.test', '*.example.test', 'www.example.test']),
		);
	});

	it('validates the successful crt.sh response after a transient failure', async () => {
		let calls = 0;
		await checkCrtSh('example.test', async () => {
			if (++calls === 1) return new Response(null, { status: 503 });
			return Response.json([{ name_value: 'retry.example.test', issuer_name: 'CN=Example CA' }]);
		});
		expect(calls).toBe(2);
	});

	it('reports a persistent crt.sh outage instead of passing on fallback data', async () => {
		await expect(checkCrtSh('example.test', async () => new Response(null, { status: 503 }))).rejects.toMatchObject({
			name: 'TransientCrtShError',
			message: expect.stringContaining('crt.sh did not supply certificate data: http_error (HTTP 503)'),
		});
	});

	it('does not retry the live probe when crt.sh returns malformed data before a gateway failure', async () => {
		let calls = 0;
		const probe = checkCrtSh('example.test', async () => {
			if (++calls === 1) return new Response('invalid JSON');
			return new Response(null, { status: 502 });
		});
		await expect(probe).rejects.toMatchObject({ name: 'Error', message: expect.stringContaining('crt.sh did not supply certificate data') });
		expect(calls).toBe(2);
	});

	it('lets the tool time out and retry when a 200 response stalls mid-body', async () => {
		vi.useFakeTimers();
		try {
			let calls = 0;
			const pending = checkCrtSh('example.test', async () => {
				if (++calls === 1) return new Response(new ReadableStream<Uint8Array>());
				return Response.json([{ name_value: 'retry.example.test', issuer_name: 'CN=Example CA' }]);
			});
			await vi.advanceTimersByTimeAsync(CT_SOURCE_TIMEOUT_MS + 1000);
			expect(calls).toBe(2);
			await pending;
		} finally {
			vi.useRealTimers();
		}
	});

	// A cold crt.sh request can take longer than the entire synchronous handler budget.
	// Wait for fresh headers once per probe, then give the original unread response
	// to the tool. The normal body deadline and exact name comparison still apply.
	async function checkFreshCrtShResponse(seed: string, request: typeof fetch) {
		const url = `https://crt.sh/?q=%25.${encodeURIComponent(seed)}&output=json&exclude=expired`;
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), 45_000);
		const start = Date.now();
		let response: Response;
		try {
			response = await request(url, { redirect: 'manual', signal: controller.signal });
		} catch (error) {
			if (!controller.signal.aborted) throw error;
			throw Object.assign(new Error('Timed out waiting for live crt.sh headers after 45s'), { name: 'TransientCrtShError' });
		} finally {
			clearTimeout(timer);
		}
		if (seed === corpus.seed) {
			console.info(`crt.sh data check received HTTP ${response.status} after ${Date.now() - start}ms outside the handler deadline.`);
		}
		// A gateway may leave its error body open. Release it at headers and
		// let the test runner wait before making another upstream request.
		if (transientStatuses.has(response.status)) {
			void disposeUnreadResponseBody(response);
			throw Object.assign(new Error(`Live crt.sh data probe returned HTTP ${response.status}`), { name: 'TransientCrtShError' });
		}
		let used = false;
		try {
			await checkCrtSh(seed, async (input, init) => {
				if ((input instanceof Request ? input.url : String(input)) !== url) throw new Error('Unexpected crt.sh query');
				if (used) return request(input, init);
				used = true;
				return response;
			});
		} finally {
			if (!used) void disposeUnreadResponseBody(response);
		}
	}

	it.each([502, 503, 504])('defers a live HTTP %i to the spaced retry without an immediate duplicate query', async (status) => {
		const cancel = vi.fn();
		const request = vi.fn(async () => new Response(new ReadableStream<Uint8Array>({ cancel }), { status }));
		await expect(checkFreshCrtShResponse('example.test', request)).rejects.toMatchObject({
			name: 'TransientCrtShError',
			message: expect.stringContaining(String(status)),
		});
		expect(request).toHaveBeenCalledOnce();
		expect(cancel).toHaveBeenCalledOnce();
	});

	it('accepts slow headers on the first data probe without a second query', async () => {
		vi.useFakeTimers();
		try {
			const request = vi.fn(async () => {
				await new Promise((resolve) => setTimeout(resolve, 34_000));
				return Response.json([{ name_value: 'slow.example.test', issuer_name: 'CN=Example CA' }]);
			});
			const pending = checkFreshCrtShResponse('example.test', request);
			await vi.advanceTimersByTimeAsync(34_000);
			await pending;
			expect(request).toHaveBeenCalledOnce();
		} finally {
			vi.useRealTimers();
		}
	});

	it('fails over at the production source deadline even when the data probe would still be waiting', async () => {
		vi.useFakeTimers();
		const { restore } = setupFetchMock();
		const hosts: string[] = [];
		try {
			globalThis.fetch = async (input, init) => {
				const host = new URL(input instanceof Request ? input.url : String(input)).hostname;
				hosts.push(host);
				if (host === 'api.certspotter.com') {
					return new Promise<Response>((_resolve, reject) => {
						init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
					});
				}
				return Response.json([{ name_value: 'backup.example.test' }]);
			};
			const pending = discoverSubdomains('example.test', undefined, undefined, {
				deadlineMs: Date.now() + DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS,
			});
			await vi.advanceTimersByTimeAsync(CERTSPOTTER_TIMEOUT_MS - 1);
			expect(hosts).toEqual(['api.certspotter.com']);
			await vi.advanceTimersByTimeAsync(1);
			const result = await pending;
			expect(hosts).toEqual(['api.certspotter.com', 'crt.sh']);
			expect(result.sources).toEqual(['crtsh']);
			expect(result.coverage?.perSource.find((s) => s.source === 'certspotter')?.outcome).toBe('timeout');
		} finally {
			restore();
			vi.useRealTimers();
		}
	});

	it('aborts a stalled live data probe after 45 seconds', async () => {
		vi.useFakeTimers();
		try {
			const pending = checkFreshCrtShResponse('example.test', async (_input, init) => {
				return new Promise<Response>((_resolve, reject) => {
					init?.signal?.addEventListener('abort', () => reject(new Error('Aborted')), { once: true });
				});
			});
			const failure = expect(pending).rejects.toMatchObject({ name: 'TransientCrtShError', message: expect.stringContaining('45s') });
			await vi.advanceTimersByTimeAsync(45_000);
			await failure;
		} finally {
			vi.useRealTimers();
		}
	});

	async function checkCrtSh(seed: string, request: typeof fetch, fixtureNames?: Set<string>) {
		const { restore } = setupFetchMock();
		const queries: URL[] = [];
		const outcomes: string[] = [];
		let onlyTransientFailures = true;
		let httpStatus: number | undefined;
		let observed: ReturnType<typeof readTextResponseCappedDetailed> | undefined;
		let started = 0;
		globalThis.fetch = async (input, init) => {
			const url = new URL(input instanceof Request ? input.url : input.toString());
			// The tool tries CertSpotter between crt.sh attempts. Keep this check specific to crt.sh.
			if (url.origin === 'https://api.certspotter.com') return new Response(null, { status: 503 });
			queries.push(url);
			if (url.origin !== 'https://crt.sh') throw new Error('Unexpected certificate source');
			httpStatus = undefined;
			started = Date.now();
			const response = await request(input, init);
			httpStatus = response.status;
			// Observe concurrently under the same deadline. Parse only after the tool finishes.
			if (response.ok && !fixtureNames) observed = readTextResponseCappedDetailed(response.clone(), 5 * 1024 * 1024, init?.signal ?? undefined);
			return response;
		};
		try {
			const result = await discoverSubdomains(seed, undefined, undefined, {
				onSourceOutcome(source, outcome) {
					if (source !== 'crtsh') return;
					onlyTransientFailures &&= outcome === 'timeout' || (outcome === 'http_error' && transientStatuses.has(httpStatus ?? 0));
					const status = httpStatus === undefined ? '' : ` (HTTP ${httpStatus})`;
					outcomes.push(`${outcome}${status} after ${Date.now() - started}ms`);
				},
			});
			expect(result.domain).toBe(seed);
			expect(queries.length).toBeGreaterThan(0);
			for (const { origin, searchParams } of queries) {
				expect(origin).toBe('https://crt.sh');
				expect(searchParams.get('q')).toBe(`%.${seed}`);
				expect(searchParams.get('exclude')).toBe('expired');
				expect(searchParams.get('output')).toBe('json');
			}
			if (!result.sources?.includes('crtsh')) {
				const error = new Error(`crt.sh did not supply certificate data: ${outcomes.join(', ')}`);
				if (outcomes.length && onlyTransientFailures) error.name = 'TransientCrtShError';
				throw error;
			}
			expect(result.sources).toEqual(['crtsh']);
			const expected = fixtureNames ?? namesFromResponse(JSON.parse((await observed)?.text ?? 'null'), seed);
			expect([...expected].some((name) => !name.startsWith('*.'))).toBe(true);
			expect(result.totalSubdomains).toBe(expected.size);
			expect(new Set(result.subdomains.map(({ subdomain }) => subdomain))).toEqual(expected);
		} finally {
			restore();
		}
	}

	// VITE_LIVE_CERTSPOTTER=1 requires a complete live read. Partial results are
	// useful in production and covered separately in discover-subdomains-resilience.
	const liveBackup = import.meta.env.VITE_LIVE_CERTSPOTTER === '1';
	// A 429 can arrive on the terminal page. Allow one fresh attempt after
	// reserving time for both requests. Never extend a production tool deadline.
	const quotaWaitMs = 12 * 60_000;
	const backupOptions = {
		timeout: 30_000,
		retry: liveBackup
			? { count: 1, delay: quotaWaitMs, condition: (error: { name?: string }) => error.name === 'LiveCertSpotterQuotaError' }
			: 0,
	};
	it(`uses ${liveBackup ? 'live' : 'fixture'} CertSpotter before crt.sh on an owned-index miss`, backupOptions, async () => {
		const seed = liveBackup ? corpus.seed : 'example.test';
		const request = globalThis.fetch.bind(globalThis);
		const { restore } = setupFetchMock();
		const requests: URL[] = [];
		const statuses: number[] = [];
		let retryWithinBudget = false;
		globalThis.fetch = async (input, init) => {
			const url = new URL(input instanceof Request ? input.url : input.toString());
			requests.push(url);
			if (liveBackup && url.origin === 'https://api.certspotter.com') {
				const response = await request(input, init);
				statuses.push(response.status);
				if (response.status === 429) {
					const header = response.headers.get('retry-after')?.trim() ?? '';
					const waitMs = /^\d+$/.test(header) ? Number(header) * 1000 : Date.parse(header) - Date.now();
					retryWithinBudget = waitMs >= 0 && waitMs <= quotaWaitMs;
					console.info('CertSpotter Retry-After seconds:', Number.isFinite(waitMs) ? Math.ceil(waitMs / 1000) : 'unspecified');
				}
				return response;
			}
			if (url.hostname === 'crt.sh') return new Response(null, { status: 503 });
			if (url.hostname === 'api.certspotter.com') return Response.json(url.searchParams.has('after') ? [] : [{ id: '1', dns_names: ['backup.example.test'] }]);
			throw new Error('Unexpected certificate source');
		};
		try {
			const deadlineMs = Date.now() + DISCOVER_SUBDOMAINS_SYNC_BUDGET_MS;
			const owned = { fetch: vi.fn(async () => Response.json({ domain: seed, subdomains: [], certificateCount: 0, coverage: { source: 'bv-ct-index', truncated: false } })) };
			const result = await discoverSubdomains(seed, owned, undefined, { deadlineMs });
			expect(owned.fetch).toHaveBeenCalledOnce();
			if (liveBackup) {
				console.info(`Live CertSpotter HTTP statuses [${statuses.join(', ')}], index exhausted ${result.sourceIndexExhausted}.`);
				expect(statuses.length).toBeGreaterThan(0);
				if (retryWithinBudget && statuses.at(-1) === 429 && statuses.slice(0, -1).every((s) => s === 200)) {
					const error = new Error('Live CertSpotter quota exhausted before pagination completed');
					error.name = 'LiveCertSpotterQuotaError';
					throw error;
				}
				expect(statuses, 'CertSpotter must return every requested page successfully').toEqual(statuses.map(() => 200));
				expect(result.sourceIndexExhausted, 'CertSpotter stopped before the end of the index').toBe(true);
			}
			expect(result.coverage?.notConsulted).toContain('crtsh');
			expect(requests.length).toBeGreaterThan(1);
			for (const url of requests) {
				expect(url.origin).toBe('https://api.certspotter.com');
				expect(url.searchParams.get('domain')).toBe(seed);
			}
			expect(result.coverage?.perSource.find(({ source }) => source === 'certspotter')?.outcome).toBe('ok');
			expect(result.sources).toEqual(['certspotter']);
			expect(Date.now()).toBeLessThan(deadlineMs);
			const names = result.subdomains.map(({ subdomain }) => subdomain);
			expect(names.length).toBeGreaterThan(0);
			expect(names.every((name) => name.endsWith(`.${seed}`))).toBe(true);
			if (!liveBackup) expect(names).toEqual(['backup.example.test']);
		} finally {
			restore();
		}
	});
});

function namesFromResponse(rows: { name_value: string }[] | null, seed: string) {
	if (!Array.isArray(rows) || !rows.length) throw new Error('No non-empty certificate list in the live crt.sh response');
	const names = rows.flatMap(({ name_value }) =>
		name_value
			.toLowerCase()
			.split('\n')
			.map((name) => name.trim()),
	);
	return new Set(names.filter((name) => name.endsWith(`.${seed}`)));
}

describe('Asset Discovery Integration (Live)', () => {
	it('should discover expected brand domains via NS correlation', async () => {
		// For NS signal to work, we must provide candidates to correlate
		const result = await discoverBrandDomains(corpus.seed, {
			signals: ['ns'],
			candidate_domains: corpus.groundTruth.brandDomains.map(d => d.domain),
			min_confidence: 0.1
		});

		const candidates = result.findings
			.filter(f => f.metadata?.candidate)
			.map(f => ({
				domain: f.metadata?.candidate as string,
				signals: f.metadata?.signals as string[]
			}));

		for (const expected of corpus.groundTruth.brandDomains) {
			const match = candidates.find(c => c.domain === expected.domain);
			expect(match, `Expected to find brand domain ${expected.domain} in ${JSON.stringify(candidates)}`).toBeDefined();
			for (const signal of expected.signals) {
				expect(match!.signals).toContain(signal);
			}
		}
	}, 30000);

	it('should identify shadow variants and their registration status', async () => {
		const result = await checkShadowDomains(corpus.seed);
		
		expect(result.category).toBe('shadow_domains');
		
		const findingDetails = result.findings.map(f => f.detail).join(' | ');
		
		for (const expected of corpus.groundTruth.shadowVariants) {
			const finding = result.findings.find(f => f.detail.toLowerCase().includes(expected.domain.toLowerCase()));
			expect(finding, `Expected to find shadow variant ${expected.domain} in findings: ${findingDetails}`).toBeDefined();
			expect(finding!.severity).toBe(expected.expectedSeverity);
		}
	}, 30000);
});

