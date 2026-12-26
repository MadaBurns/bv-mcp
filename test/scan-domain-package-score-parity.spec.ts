// SPDX-License-Identifier: BUSL-1.1

/**
 * Contract: `scan_domain`'s published `score` IS the `@blackveil/dns-checks`
 * scoring result for the checks it submitted — no worker-side post-scoring
 * adjustment (scoring model 2.0.0 removed the category-interaction penalty layer).
 *
 * The fixture is a mail domain with MX but NO SPF, NO DMARC and NO DKIM — exactly the
 * correlated-weakness shape the deleted layer used to dock (`no_spf_no_dmarc` −10,
 * `no_spf_no_dkim` −5, `weak_dkim_permissive_dmarc` −5). Re-introducing ANY
 * post-scoring subtraction makes `score.overall` diverge from the package output and
 * fails the equality assertions below. A guard assertion confirms the fixture really
 * is in that weak shape, so the equality cannot hold vacuously on a healthy domain.
 */

import { assert, describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { checkHTTPSecurity, checkSPF, SPF_PARITY_FIXTURES } from '@blackveil/dns-checks';
import { computeScanScore, computeProfileAwareScanScore, spfAllowsAnySender } from '@blackveil/dns-checks/scoring';
import { setupFetchMock, createDohResponse, nsResponse, httpResponse, txtResponse } from './helpers/dns-mock';
import { IN_MEMORY_CACHE } from '../src/lib/cache';

const { restore } = setupFetchMock();

beforeEach(() => IN_MEMORY_CACHE.clear());
afterEach(() => restore());

/** MX present, no CAA or DNSSEC, empty TXT by default. */
function mockMailDomain(txt: Record<string, string[]> = {}, web = (_url: string, _method: string) => httpResponse('OK')) {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request, init?: RequestInit) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
		if (!url.includes('cloudflare-dns.com')) return Promise.resolve(web(url, init?.method ?? 'GET'));
		const params = new URL(url).searchParams;
		if (['TXT', '16'].includes(params.get('type') ?? '')) {
			const name = params.get('name') ?? '';
			return Promise.resolve(txtResponse(name, txt[name] ?? []));
		}
		if (url.includes('type=MX') || url.includes('type=15')) {
			return Promise.resolve(
				createDohResponse([{ name: 'example.com', type: 15 }], [{ name: 'example.com', type: 15, TTL: 300, data: '10 mail.example.com.' }]),
			);
		}
		if (url.includes('type=NS') || url.includes('type=2')) {
			return Promise.resolve(nsResponse('example.com', ['ns1.example.com.', 'ns2.example.com.']));
		}
		return Promise.resolve(createDohResponse([], []));
	});
}

describe('scan_domain score parity with @blackveil/dns-checks', () => {
	it('reports score.overall and grade equal to the package output for the same submitted checks (weak mail domain)', async () => {
		mockMailDomain();
		const { scanDomain } = await import('../src/tools/scan-domain');
		const result = await scanDomain('example.com', undefined, { forceRefresh: true });

		// Guard: the fixture is the weak shape the deleted interaction rules targeted.
		expect(result.score.categoryScores.spf).toBe(0);
		expect(result.score.categoryScores.dmarc).toBe(0);
		expect(typeof result.score.overall).toBe('number');

		// Parity with the package for the exact checks + context scan_domain scored.
		const fromPackage = computeScanScore(result.checks, result.context);
		expect(result.score.overall).toBe(fromPackage.overall);
		expect(result.score.grade).toBe(fromPackage.grade);
		expect(result.score.categoryScores).toEqual(fromPackage.categoryScores);

		// And with the package's profile-aware entry point for the same profile.
		const profileAware = computeProfileAwareScanScore(result.checks, { profile: result.context.profile });
		expect(result.score.overall).toBe(profileAware.score.overall);
		expect(result.score.grade).toBe(profileAware.score.grade);
	});

	it('keeps the published interactionEffects field, always empty', async () => {
		mockMailDomain();
		const { scanDomain } = await import('../src/tools/scan-domain');
		const result = await scanDomain('example.com', undefined, { forceRefresh: true });

		expect(result).toHaveProperty('interactionEffects');
		expect(result.interactionEffects).toEqual([]);
	});
});

describe('scan_domain SPF corpus with an explicit mail profile', () => {
	it.each([
		['permissive +all', true, []],
		['open include', true, [['open_include', 'critical']]],
		['open redirect', true, [['open_redirect', 'critical']]],
		['malformed target', false, []],
		['neutral redirect', false, [['open_redirect', 'low']]],
		['>10 DNS lookups (RFC 7208 §4.6.4)', false, []],
	] as const)('%s', async (name, allowsAnySender, issues) => {
		const fx = SPF_PARITY_FIXTURES.find((fixture) => fixture.name === name);
		assert.isDefined(fx);
		mockMailDomain(fx.txtByName);
		const { scanDomain } = await import('../src/tools/scan-domain');
		const { resolveSpfChain } = await import('../src/tools/resolve-spf-chain');
		const scan = await scanDomain(fx.domain, undefined, { forceRefresh: true, profile: 'mail_enabled' });
		const actual = scan.checks.find((check) => check.category === 'spf');
		assert.isDefined(actual);
		const expected = await checkSPF(fx.domain, async (host, type) => type === 'TXT' ? (fx.txtByName[host] ?? []) : []);
		expect(actual.score).toBe(fx.expectedScore);
		expect(actual.verdict).toBe(expected.verdict);
		expect(actual.verdict).toBe(name === 'malformed target' ? 'clean' : 'findings');
		expect(spfAllowsAnySender(actual)).toBe(allowsAnySender);
		const checks = scan.checks.map((check) => check === actual ? expected : check);
		const score = computeScanScore(checks, scan.context);
		expect(scan.score.overall).toBe(score.overall);
		expect(scan.score.categoryScores.spf).toBe(fx.expectedScore);

		const chain = await resolveSpfChain(fx.domain);
		expect(chain.limit).toBe(10);
		expect(chain.overLimit).toBe(name.startsWith('>10'));
		expect(chain.issues.filter((issue) => issue.type.startsWith('open_')).map((issue) => [issue.type, issue.severity])).toEqual(issues);
	});
});

describe('scan_domain HTTP redirect with a refused HEAD', () => {
	it.each([403, 200])('grades only a usable page after GET returns %i', async (status) => {
		const home = 'https://example.com/home';
		const methods: string[] = [];
		function web(url: string, method: string) {
			if (url === home) {
				methods.push(method);
				if (method === 'GET' && status === 200) {
					return new Response('page', {
						headers: { 'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" },
					});
				}
				return new Response(null, { status: 403 });
			}
			if (url.replace(/\/$/, '') === 'https://example.com') return new Response(null, { status: 301, headers: { location: home } });
			return httpResponse('OK');
		}
		mockMailDomain({}, web);
		const { scanDomain } = await import('../src/tools/scan-domain');
		const scan = await scanDomain('example.com', undefined, { forceRefresh: true, profile: 'web_only' });
		const actual = scan.checks.find((check) => check.category === 'http_security');
		assert.isDefined(actual);
		expect(methods).toContain('HEAD');
		expect(methods).toContain('GET');
		const expected = await checkHTTPSecurity('example.com', async (url, init) => web(url, init?.method ?? 'GET'));
		expect(actual.verdict).toBe(expected.verdict);
		expect(actual.score).toBe(expected.score);
		const score = computeScanScore(scan.checks.map((check) => check === actual ? expected : check), scan.context);
		expect(scan.score.overall).toBe(score.overall);
		if (status === 403) {
			expect(actual.verdict).toBe('not_assessed');
			expect(actual.findings.map((finding) => finding.title)).toEqual(['HTTP check blocked by security appliance']);
			expect(scan.score.categoryScores).not.toHaveProperty('http_security');
			expect(actual.findings.some((finding) => finding.metadata?.missingControl)).toBe(false);
		} else {
			expect(actual.verdict).toBe('findings');
			const titles = actual.findings.map((finding) => finding.title);
			expect(titles).not.toContain('No Content-Security-Policy');
			expect(titles).toContain('No X-Content-Type-Options');
			expect(scan.score.categoryScores.http_security).toBe(expected.score);
		}
	});
});
