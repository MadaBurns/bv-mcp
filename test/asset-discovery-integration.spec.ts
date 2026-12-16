import { describe, it, expect } from 'vitest';
import { readJsonResponseCapped } from '../src/lib/response-body';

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

describe('Asset Discovery Integration (Live)', () => {
	it('returns the in-scope names in the live crt.sh response', async ({ skip }) => {
		// Certificate renewals change the literal SANs. Observe the same response without a second network request.
		const originalFetch = globalThis.fetch;
		const queries: URL[] = [];
		const bodies: Promise<{ name_value: string }[] | null>[] = [];
		globalThis.fetch = async (input, init) => {
			const url = new URL(input instanceof Request ? input.url : input.toString());
			if (url.hostname !== 'crt.sh') return originalFetch.call(globalThis, input, init);
			queries.push(url);
			const response = await originalFetch.call(globalThis, input, init);
			if (response.ok) bodies.push(readJsonResponseCapped<{ name_value: string }[]>(response.clone(), 5 * 1024 * 1024));
			return response;
		};
		try {
			const result = await discoverSubdomains(corpus.seed);
			expect(result.domain).toBe(corpus.seed);
			expect(queries.length).toBeGreaterThan(0);
			for (const { searchParams } of queries) {
				expect(searchParams.get('q')).toBe(`%.${corpus.seed}`);
				expect(searchParams.get('exclude')).toBe('expired');
				expect(searchParams.get('output')).toBe('json');
			}
			if (!bodies.length) skip('No successful HTTP response from crt.sh');
			const rows = (await Promise.all(bodies)).find((body) => Array.isArray(body) && body.length > 0);
			if (!rows) throw new Error('No non-empty certificate list in the successful crt.sh response');
			const names = rows.flatMap(({ name_value }) =>
				name_value
					.toLowerCase()
					.split('\n')
					.map((name) => name.trim()),
			);
			const expected = new Set(names.filter((name) => name.endsWith(`.${corpus.seed}`)));
			expect([...expected].some((name) => !name.startsWith('*.'))).toBe(true);
			expect(result.totalSubdomains).toBe(expected.size);
			expect(new Set(result.subdomains.map(({ subdomain }) => subdomain))).toEqual(expected);
		} finally {
			globalThis.fetch = originalFetch;
		}
	}, 30000);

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

