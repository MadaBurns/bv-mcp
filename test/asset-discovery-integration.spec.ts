// SPDX-License-Identifier: BUSL-1.1
import { describe, it, expect, vi } from 'vitest';
import { readTextResponseCappedDetailed } from '../src/lib/response-body';
import { setupFetchMock } from './helpers/dns-mock';

// Import the actual tools (unmocked)
import { discoverBrandDomains } from '../src/tools/discover-brand-domains';
import { CT_SOURCE_TIMEOUT_MS, discoverSubdomains } from '../src/tools/discover-subdomains';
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
	it(`returns the in-scope names in the ${live ? 'live' : 'fixture'} crt.sh response`, async () => {
		if (live) return checkCrtSh(corpus.seed, globalThis.fetch.bind(globalThis));
		await checkCrtSh(
			'example.test',
			async () =>
				Response.json([
					{ name_value: 'API.example.test\n*.example.test\nexample.test\nother.invalid', issuer_name: 'CN=Example CA' },
					{ name_value: 'api.example.test\nwww.example.test\nnotexample.test', issuer_name: 'CN=Example CA' },
				]),
			new Set(['api.example.test', '*.example.test', 'www.example.test']),
		);
	}, 30_000);

	it('validates the successful crt.sh response after a transient failure', async () => {
		let calls = 0;
		await checkCrtSh('example.test', async () => {
			if (++calls === 1) return new Response(null, { status: 503 });
			return Response.json([{ name_value: 'retry.example.test', issuer_name: 'CN=Example CA' }]);
		});
		expect(calls).toBe(2);
	});

	it('reports a persistent crt.sh outage instead of passing on fallback data', async () => {
		await expect(checkCrtSh('example.test', async () => new Response(null, { status: 503 }))).rejects.toThrow(
			'crt.sh did not supply certificate data: http_error (HTTP 503)',
		);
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

	async function checkCrtSh(seed: string, request: typeof fetch, fixtureNames?: Set<string>) {
		const { restore } = setupFetchMock();
		const queries: URL[] = [];
		const outcomes: string[] = [];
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
			if (!result.sources?.includes('crtsh')) throw new Error(`crt.sh did not supply certificate data: ${outcomes.join(', ')}`);
			expect(result.sources).toEqual(['crtsh']);
			const expected = fixtureNames ?? namesFromResponse(JSON.parse((await observed)?.text ?? 'null'), seed);
			expect([...expected].some((name) => !name.startsWith('*.'))).toBe(true);
			expect(result.totalSubdomains).toBe(expected.size);
			expect(new Set(result.subdomains.map(({ subdomain }) => subdomain))).toEqual(expected);
		} finally {
			restore();
		}
	}

	it('uses CertSpotter when crt.sh returns 503', async () => {
		const { restore } = setupFetchMock();
		const requests: URL[] = [];
		globalThis.fetch = async (input) => {
			const url = new URL(input instanceof Request ? input.url : input.toString());
			requests.push(url);
			if (url.hostname === 'crt.sh') return new Response(null, { status: 503 });
			if (url.hostname === 'api.certspotter.com') return Response.json([{ id: '1', dns_names: ['backup.example.test'] }]);
			throw new Error('Unexpected certificate source');
		};
		try {
			const result = await discoverSubdomains('example.test');
			expect(requests.map((url) => url.hostname)).toEqual(['crt.sh', 'api.certspotter.com']);
			expect(requests[1].searchParams.get('domain')).toBe('example.test');
			expect(result.sources).toEqual(['certspotter']);
			expect(result.subdomains.map(({ subdomain }) => subdomain)).toEqual(['backup.example.test']);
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

