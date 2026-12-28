// SPDX-License-Identifier: BUSL-1.1
import { describe, it, expect } from 'vitest';
import { readJsonResponseCapped } from '../src/lib/response-body';
import { setupFetchMock } from './helpers/dns-mock';

// Import the actual tools (unmocked)
import { discoverBrandDomains } from '../src/tools/discover-brand-domains';
import { discoverSubdomains } from '../src/tools/discover-subdomains';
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
		const seed = live ? corpus.seed : 'example.test';
		const { restore } = setupFetchMock();
		const originalFetch = globalThis.fetch;
		const queries: URL[] = [];
		let rows: { name_value: string }[] | null = null;
		globalThis.fetch = async (input, init) => {
			const url = new URL(input instanceof Request ? input.url : input.toString());
			queries.push(url);
			if (url.hostname !== 'crt.sh') throw new Error('Unexpected certificate source');
			if (!live) {
				return Response.json([
					{ name_value: 'API.example.test\n*.example.test\nexample.test\nother.invalid', issuer_name: 'CN=Example CA' },
					{ name_value: 'api.example.test\nwww.example.test\nnotexample.test', issuer_name: 'CN=Example CA' },
				]);
			}
			const response = await originalFetch.call(globalThis, input, init);
			if (response.ok) rows = await readJsonResponseCapped<{ name_value: string }[]>(response.clone(), 5 * 1024 * 1024);
			return response;
		};
		try {
			const result = await discoverSubdomains(seed);
			expect(result.domain).toBe(seed);
			expect(queries.map((url) => url.origin)).toEqual(['https://crt.sh']);
			const { searchParams } = queries[0];
			expect(searchParams.get('q')).toBe(`%.${seed}`);
			expect(searchParams.get('exclude')).toBe('expired');
			expect(searchParams.get('output')).toBe('json');
			expect(result.sources).toEqual(['crtsh']);
			const expected = live ? namesFromResponse(rows, seed) : new Set(['api.example.test', '*.example.test', 'www.example.test']);
			expect([...expected].some((name) => !name.startsWith('*.'))).toBe(true);
			expect(result.totalSubdomains).toBe(expected.size);
			expect(new Set(result.subdomains.map(({ subdomain }) => subdomain))).toEqual(expected);
		} finally {
			restore();
		}
	}, 30_000);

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

