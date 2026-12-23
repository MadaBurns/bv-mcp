// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach, vi } from 'vitest';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Build a DoH A-record response. */
function aResponse(name: string, ips: string[]) {
	return createDohResponse(
		[{ name, type: 1 }],
		ips.map((ip) => ({ name, type: 1, TTL: 300, data: ip })),
	);
}

/** Build a DoH MX-record response. */
function mxResponse(domain: string, entries: Array<{ priority: number; exchange: string }>) {
	return createDohResponse(
		[{ name: domain, type: 15 }],
		entries.map((e) => ({ name: domain, type: 15, TTL: 300, data: `${e.priority} ${e.exchange}.` })),
	);
}

/** Build an empty DoH response (NXDOMAIN / no answers). */
function emptyResponse(name: string) {
	return createDohResponse([{ name, type: 1 }], []);
}

/**
 * The 6 RBL zones used by check_rbl. Spamhaus ZEN is intentionally excluded —
 * bv-mcp has no reliable ZEN query path, so it is never queried or counted.
 * `zen.spamhaus.org` is kept in this fixture list ONLY so the mock can assert
 * it is never queried.
 *
 * SORBS (dnsbl.sorbs.net) was removed in #814 — the whole sorbs.net domain
 * NXDOMAINs (SORBS shut down mid-2024), so a "not listed" verdict there is
 * unfalsifiable, not a measurement.
 */
const RBL_ZONES = ['bl.spamcop.net', 'dnsbl-1.uceprotect.net', 'dnsbl-2.uceprotect.net', 'bl.mailspike.net', 'b.barracudacentral.org', 'psbl.surriel.com'];

/** Dead zone — must NEVER appear in a query. Tracked separately from RBL_ZONES (#814). */
const SORBS_ZONE = 'dnsbl.sorbs.net';

/** ZEN zone — must NEVER appear in a query. Tracked separately from RBL_ZONES. */
const ZEN_ZONE = 'zen.spamhaus.org';

/**
 * Build a fetch mock that routes MX, A, and RBL queries.
 *
 * @param mxEntries - MX records returned for the domain
 * @param mxIps - Map of MX hostname to IP addresses
 * @param rblAnswers - Map of "reversed.zone" to RBL response IPs (empty = clean)
 * @param domainAIps - Fallback A records for domain itself (when no MX)
 * @param dnsErrors - Set of zone names that should return DNS errors
 */
function buildFetchMock(opts: {
	domain?: string;
	mxEntries?: Array<{ priority: number; exchange: string }>;
	mxIps?: Record<string, string[]>;
	rblAnswers?: Record<string, string[]>;
	domainAIps?: string[];
	dnsErrors?: Set<string>;
}) {
	const domain = opts.domain ?? 'example.com';
	const mxEntries = opts.mxEntries ?? [];
	const mxIps = opts.mxIps ?? {};
	const rblAnswers = opts.rblAnswers ?? {};
	const domainAIps = opts.domainAIps ?? [];
	const dnsErrors = opts.dnsErrors ?? new Set();

	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

		// MX query for the domain
		if (url.includes(`name=${domain}`) && url.includes('type=MX')) {
			return Promise.resolve(mxResponse(domain, mxEntries));
		}
		// Also match URL-encoded MX query
		if (url.includes(`name=${encodeURIComponent(domain)}`) && url.includes('type=MX')) {
			return Promise.resolve(mxResponse(domain, mxEntries));
		}

		// A record queries for MX hostnames
		for (const [host, ips] of Object.entries(mxIps)) {
			if (url.includes(`name=${host}`) && url.includes('type=A')) {
				return Promise.resolve(aResponse(host, ips));
			}
		}

		// A record query for domain itself (fallback when no MX)
		if (url.includes(`name=${domain}`) && url.includes('type=A')) {
			return Promise.resolve(aResponse(domain, domainAIps));
		}

		// RBL queries — check for reversed IP + zone patterns
		for (const zone of RBL_ZONES) {
			if (url.includes(zone)) {
				// Check DNS error zones
				if (dnsErrors.has(zone)) {
					return Promise.reject(new Error('DNS timeout'));
				}

				// Find matching rbl answer
				for (const [key, ips] of Object.entries(rblAnswers)) {
					if (url.includes(key)) {
						const queryName = key;
						return Promise.resolve(aResponse(queryName, ips));
					}
				}

				// Default: not listed (empty)
				return Promise.resolve(emptyResponse('rbl-query'));
			}
		}

		// Default empty response
		return Promise.resolve(emptyResponse('unknown'));
	});
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('checkRbl', () => {
	async function run(domain = 'example.com', dnsOptions?: import('../src/lib/dns-types').QueryDnsOptions) {
		const { checkRbl } = await import('../src/tools/check-rbl');
		return checkRbl(domain, dnsOptions);
	}

	it('NEVER queries Spamhaus ZEN or SORBS — both are dropped unconditionally (neither queried nor counted)', async () => {
		const queriedZones = new Set<string>();
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			const name = new URL(url).searchParams.get('name') ?? '';
			const type = new URL(url).searchParams.get('type') ?? '';
			if (name === 'example.com' && type === 'MX') {
				return Promise.resolve(mxResponse('example.com', [{ priority: 10, exchange: 'mail.example.com' }]));
			}
			if (name === 'mail.example.com' && type === 'A') {
				return Promise.resolve(aResponse('mail.example.com', ['203.0.113.1']));
			}
			if (name.endsWith(`.${ZEN_ZONE}`)) {
				// ZEN must NEVER be queried — record it so the assertion below fails if it is.
				queriedZones.add(ZEN_ZONE);
				return Promise.resolve(aResponse(name, ['127.0.0.2']));
			}
			if (name.endsWith(`.${SORBS_ZONE}`)) {
				// SORBS must NEVER be queried (#814) — record it so the assertion below fails if it is.
				queriedZones.add(SORBS_ZONE);
				return Promise.resolve(emptyResponse(name));
			}
			for (const zone of RBL_ZONES) {
				if (name.endsWith(`.${zone}`)) {
					queriedZones.add(zone);
					return Promise.resolve(emptyResponse(name));
				}
			}
			return Promise.resolve(emptyResponse('unknown'));
		});

		const result = await run(); // ZEN and SORBS are dropped regardless of dnsOptions
		// ZEN never queried.
		expect(queriedZones.has(ZEN_ZONE)).toBe(false);
		// SORBS never queried (#814 — dead zone, NXDOMAINs cross-resolver since mid-2024).
		expect(queriedZones.has(SORBS_ZONE)).toBe(false);
		// No ZEN/Spamhaus verdict emitted (no high listing, no quota finding).
		expect(result.findings.some((f) => /spamhaus/i.test(f.title) || /spamhaus/i.test(f.detail))).toBe(false);
		expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
		// Clean message counts only the 6 active (non-ZEN, non-SORBS) zones.
		const cleanFinding = result.findings.find((f) => /clean|not listed/i.test(f.title));
		expect(cleanFinding).toBeDefined();
		expect(cleanFinding!.detail).toContain('6 RBLs');
		expect((cleanFinding!.metadata?.zones as string[]) ?? []).not.toContain(ZEN_ZONE);
		expect((cleanFinding!.metadata?.zones as string[]) ?? []).not.toContain(SORBS_ZONE);
		expect((cleanFinding!.metadata?.zones as string[]) ?? []).toEqual(RBL_ZONES);
	});

	it('NEVER queries Spamhaus ZEN even when a secondary-resolver token is supplied', async () => {
		const queriedZones = new Set<string>();
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			const name = new URL(url).searchParams.get('name') ?? '';
			const type = new URL(url).searchParams.get('type') ?? '';
			if (name === 'example.com' && type === 'MX') {
				return Promise.resolve(mxResponse('example.com', [{ priority: 10, exchange: 'mail.example.com' }]));
			}
			if (name === 'mail.example.com' && type === 'A') {
				return Promise.resolve(aResponse('mail.example.com', ['203.0.113.1']));
			}
			if (name.endsWith(`.${ZEN_ZONE}`)) {
				queriedZones.add(ZEN_ZONE);
				return Promise.resolve(aResponse(name, ['127.0.0.2']));
			}
			for (const zone of RBL_ZONES) {
				if (name.endsWith(`.${zone}`)) {
					queriedZones.add(zone);
					return Promise.resolve(emptyResponse(name));
				}
			}
			return Promise.resolve(emptyResponse('unknown'));
		});

		// A secondary-resolver token used to gate ZEN; it no longer does — ZEN is gone.
		const result = await run('example.com', {
			secondaryDoh: { endpoint: 'https://doh.bv.example/dns-query', token: 'test-token' },
		});
		expect(queriedZones.has(ZEN_ZONE)).toBe(false);
		expect(result.findings.some((f) => /spamhaus/i.test(f.title) || /spamhaus/i.test(f.detail))).toBe(false);
		expect(result.findings.some((f) => f.severity === 'high')).toBe(false);
	});

	it('should report multiple listing findings when listed on multiple RBLs', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			rblAnswers: {
				'1.113.0.203.bl.spamcop.net': ['127.0.0.2'],
				'1.113.0.203.dnsbl-1.uceprotect.net': ['127.0.0.2'],
				'1.113.0.203.b.barracudacentral.org': ['127.0.0.2'],
			},
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		// 3 non-Spamhaus listings for same IP → first should be elevated to medium (2+ rule)
		const listingFindings = result.findings.filter((f) => f.title.match(/Listed on/i));
		expect(listingFindings.length).toBeGreaterThanOrEqual(3);
		// At least one should be medium (severity escalation for 2+ non-Spamhaus)
		const mediumFindings = listingFindings.filter((f) => f.severity === 'medium');
		expect(mediumFindings.length).toBeGreaterThanOrEqual(1);
	});

	it('should report info finding when clean on all RBLs', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			// No rblAnswers = clean on all
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		expect(result.passed).toBe(true);
		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.title).toMatch(/clean|not listed/i);
	});

	it('should treat Mailspike 127.0.0.10 as positive reputation (info, clean)', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			rblAnswers: {
				'1.113.0.203.bl.mailspike.net': ['127.0.0.10'],
			},
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		// No high/medium/low finding for Mailspike positive reputation
		const negativeFinding = result.findings.find(
			(f) => (f.severity === 'high' || f.severity === 'medium' || f.severity === 'low') && f.title.includes('Mailspike'),
		);
		expect(negativeFinding).toBeUndefined();
		// Should have info finding about positive reputation
		const positiveFinding = result.findings.find((f) => f.detail.includes('positive') || f.detail.includes('Mailspike'));
		expect(positiveFinding).toBeDefined();
		expect(positiveFinding!.severity).toBe('info');
	});

	it('should return partial results when one RBL has DNS error', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			rblAnswers: {
				'1.113.0.203.bl.spamcop.net': ['127.0.0.2'],
			},
			dnsErrors: new Set(['psbl.surriel.com']),
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		// Should still have SpamCop finding despite Spamhaus failure
		const spamcopFinding = result.findings.find((f) => f.title.includes('SpamCop'));
		expect(spamcopFinding).toBeDefined();
	});

	it('abstains when every blocklist lookup errors instead of claiming clean reputation', async () => {
		// A failed zone answers `listed: false`, so all six failing produced
		// "IP reputation clean — not listed on any RBL" at score 100: a passing grade
		// derived from zero measurements, cached for the check's TTL.
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			dnsErrors: new Set(RBL_ZONES),
		});

		const result = await run();
		expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
		expect(result.findings.find((f) => /clean/i.test(f.title))).toBeUndefined();
	});

	it('does not claim clean reputation when only some blocklist zones answered', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			dnsErrors: new Set(['psbl.surriel.com']),
		});

		const result = await run();
		expect(result.findings.find((f) => f.title.includes('IP reputation clean'))).toBeUndefined();
		const bounded = result.findings.find((f) => f.title.includes('zones that answered'));
		expect(bounded).toBeDefined();
		expect(bounded!.metadata).toMatchObject({ unansweredZones: 1, answeredZones: 5 });
		// A lookup that errored still costs the coverage penalty
		expect(bounded!.severity).toBe('low');
		expect(result.score).toBe(95);
	});

	it('charges only for the errored zone when one zone errors and another refuses', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
			dnsErrors: new Set(['psbl.surriel.com']),
			rblAnswers: { '1.113.0.203.b.barracudacentral.org': ['127.255.255.254'] },
		});

		const result = await run();
		expect(result.findings.find((f) => f.title === 'Barracuda query refused')!.severity).toBe('info');
		const bounded = result.findings.find((f) => f.title.includes('zones that answered'));
		expect(bounded!.severity).toBe('low');
		expect(bounded!.metadata).toMatchObject({ unansweredZones: 2, answeredZones: 4 });
		expect(result.score).toBe(95);
	});

	it('should fall back to domain A records when no MX records', async () => {
		buildFetchMock({
			mxEntries: [], // No MX records
			domainAIps: ['198.51.100.1'],
			// All clean
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		// Should have a finding about using A record fallback
		const fallbackFinding = result.findings.find((f) => f.detail.includes('A record') || f.detail.includes('fallback') || f.detail.includes('No MX'));
		expect(fallbackFinding).toBeDefined();
	});

	it('should report info finding when no MX and no A records', async () => {
		buildFetchMock({
			mxEntries: [], // No MX
			domainAIps: [], // No A records either
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		const infoFinding = result.findings.find((f) => f.severity === 'info');
		expect(infoFinding).toBeDefined();
		expect(infoFinding!.detail).toMatch(/no.*IP|no.*address|unable/i);
	});

	it('should warn about private MX IP', async () => {
		buildFetchMock({
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['192.168.1.1'] },
		});

		const result = await run();
		expect(result.category).toBe('rbl');
		const privateFinding = result.findings.find((f) => f.detail.includes('private') || f.detail.includes('192.168'));
		expect(privateFinding).toBeDefined();
		expect(privateFinding!.severity).toBe('info');
	});

	it('should not report clean reputation for malformed IPv4-like MX A data', async () => {
		const queriedNames: string[] = [];
		globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
			const parsed = new URL(url);
			const name = parsed.searchParams.get('name') ?? '';
			const type = parsed.searchParams.get('type') ?? '';
			queriedNames.push(`${name}:${type}`);

			if (name === 'example.com' && type === 'MX') {
				return Promise.resolve(mxResponse('example.com', [{ priority: 10, exchange: 'mail.example.com' }]));
			}
			if (name === 'mail.example.com' && type === 'A') {
				return Promise.resolve(aResponse('mail.example.com', ['999.0.2.1']));
			}
			return Promise.resolve(emptyResponse('unknown'));
		});

		const result = await run();

		expect(queriedNames).toEqual(['example.com:MX', 'mail.example.com:A']);
		expect(result.findings.find((f) => f.title === 'No valid public IPv4 addresses found')).toBeDefined();
		expect(result.findings.find((f) => f.title.includes('clean'))).toBeUndefined();
	});
	describe('mail servers that were not checked', () => {
		/** MX lists `hosts`; names in `servfail` answer SERVFAIL; everything else resolves or is empty. */
		function mock(hosts: string[], servfail: string[], records: Record<string, string | string[]> = {}) {
			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = new URL(input instanceof Request ? input.url : input.toString());
				const name = url.searchParams.get('name') ?? '';
				const type = url.searchParams.get('type');
				if (servfail.includes(`${name}:${type}`)) {
					return Promise.resolve(createDohResponse([{ name, type: 1 }], [], { status: 2 }));
				}
				if (type === 'MX') return Promise.resolve(mxResponse(name, hosts.map((exchange) => ({ priority: 10, exchange }))));
				return Promise.resolve(records[name] ? aResponse(name, [records[name]].flat()) : emptyResponse(name));
			});
		}

		it('abstains instead of using the apex when the MX lookup fails', async () => {
			mock([], ['example.com:MX'], { 'example.com': '198.51.100.1' });
			const result = await run();
			expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
			expect(result.findings.find((f) => /no mx|clean/i.test(f.title))).toBeUndefined();
		});

		it('names the mail server whose lookup failed', async () => {
			mock(['a.example.com', 'b.example.com'], ['b.example.com:A'], { 'a.example.com': '203.0.113.1' });
			const result = await run();
			const note = result.findings.find((f) => f.title === 'Mail servers not checked');
			expect(note?.detail).toContain('b.example.com (address lookup failed)');
			expect(result.findings.find((f) => f.title.includes('IP reputation clean'))).toBeUndefined();
			expect(result.partial).toBe(true);
		});

		it('names mail servers beyond the limit', async () => {
			const hosts = [1, 2, 3, 4, 5].map((n) => `mx${n}.example.com`);
			mock(hosts, [], Object.fromEntries(hosts.map((h, i) => [h, `203.0.113.${i + 1}`])));
			const result = await run();
			expect(result.findings.find((f) => f.title === 'Mail servers not checked')?.detail).toContain('mx5.example.com');
		});

		it('says how many addresses of a mail server were checked when it has more than the limit', async () => {
			mock(['a.example.com'], [], { 'a.example.com': [1, 2, 3, 4, 5].map((n) => `203.0.113.${n}`) });
			const result = await run();
			expect(result.findings.find((f) => f.title === 'Mail servers partly checked')?.detail).toContain('a.example.com (4 of 5)');
			expect(result.findings.some((f) => f.title.includes('IP reputation clean'))).toBe(false);
			expect(result.findings.find((f) => f.title === 'Mail servers not checked')).toBeUndefined();
		});

		it('says so when a domain with no MX has more addresses than the limit', async () => {
			const addresses = [1, 2, 3, 4, 5, 6].map((n) => `203.0.113.${n}`);
			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = new URL(input instanceof Request ? input.url : input.toString());
				const name = url.searchParams.get('name') ?? '';
				const apex = name === 'example.com' && url.searchParams.get('type') === 'A';
				return Promise.resolve(apex ? aResponse(name, addresses) : emptyResponse(name));
			});
			const result = await run();
			expect(result.findings.find((f) => f.title === 'Addresses partly checked')?.detail).toContain('example.com (4 of 6)');
			expect(result.findings.some((f) => f.title.includes('IP reputation clean'))).toBe(false);
		});

		it('is not clean when a mail server also has a private address', async () => {
			mock(['a.example.com'], [], { 'a.example.com': ['192.168.0.1', '203.0.113.1'] });
			const result = await run();
			expect(result.findings.some((f) => f.title.includes('IP reputation clean'))).toBe(false);
		});

		it('private addresses take none of the limit', async () => {
			mock(['a.example.com', 'b.example.com'], [], {
				'a.example.com': ['192.168.0.1', '192.168.0.2', '192.168.0.3', '192.168.0.4'],
				'b.example.com': '203.0.113.1',
			});
			const result = await run();
			const note = result.findings.find((f) => f.title === 'Mail servers not checked')?.detail;
			expect(note).toContain('a.example.com (private address only)');
			expect(note).not.toContain('b.example.com');
			expect(vi.mocked(globalThis.fetch).mock.calls.some(([input]) => String(input).includes('1.113.0.203.'))).toBe(true);
		});

		it('is not clean when no mail server could be checked', async () => {
			mock(['a.example.com'], [], { 'example.com': '198.51.100.1' });
			const result = await run();
			expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error' });
			expect(result.findings.find((f) => f.title === 'Mail servers not checked')?.detail).toContain('a.example.com');
			expect(result.findings.find((f) => /no mx|clean/i.test(f.title))).toBeUndefined();
		});

		it('is not clean when every blocklist answers SERVFAIL', async () => {
			mock(['a.example.com'], RBL_ZONES.map((z) => `1.113.0.203.${z}:A`), { 'a.example.com': '203.0.113.1' });
			const result = await run();
			expect(result).toMatchObject({ passed: false, checkStatus: 'error' });
		});
	});

	describe('blocklist refusal codes', () => {
		const mx = {
			mxEntries: [{ priority: 10, exchange: 'mail.example.com' }],
			mxIps: { 'mail.example.com': ['203.0.113.1'] },
		};
		const key = (zone: string) => `1.113.0.203.${zone}`;

		it.each(['127.255.255.252', '127.255.255.254', '127.255.255.255', '127.0.0.1'])(
			'does not report refusal code %s as a listing',
			async (code) => {
				buildFetchMock({ ...mx, rblAnswers: { [key('b.barracudacentral.org')]: [code] } });
				const result = await run();
				expect(result.findings.find((f) => f.title.startsWith('Listed on'))).toBeUndefined();
				const refused = result.findings.find((f) => f.title === 'Barracuda query refused');
				expect(refused).toBeDefined();
				// A refusal is not a verdict, so it must not cost points of its own
				expect(refused!.severity).toBe('info');
				expect(result.score).toBe(100); // the refusal and the coverage summary it causes are both info
				expect(refused!.metadata).toMatchObject({ zone: 'b.barracudacentral.org', returnCode: code, quotaError: true });
				expect(result.findings.find((f) => f.title.includes('IP reputation clean'))).toBeUndefined();
				expect(result.findings.find((f) => f.title.includes('zones that answered'))!.severity).toBe('info');
				expect(result.findings.find((f) => f.title.includes('zones that answered'))!.metadata).toMatchObject({
					unansweredZones: 1,
					answeredZones: 5,
				});
			},
		);

		it('still reports 127.0.0.2 as a listing', async () => {
			buildFetchMock({ ...mx, rblAnswers: { [key('bl.spamcop.net')]: ['127.0.0.2'] } });
			const result = await run();
			const listed = result.findings.find((f) => f.title === 'Listed on SpamCop');
			expect(listed).toBeDefined();
			expect(listed!.metadata).toMatchObject({ returnCode: '127.0.0.2' });
		});

		it('is inconclusive and uncached when every zone refuses', async () => {
			const rblAnswers: Record<string, string[]> = {};
			for (const z of RBL_ZONES) rblAnswers[key(z)] = ['127.255.255.254'];
			buildFetchMock({ ...mx, rblAnswers });
			const result = await run();
			expect(result).toMatchObject({ score: 0, passed: false, checkStatus: 'error', partial: true });
			expect(result.findings.find((f) => f.title.startsWith('Listed on'))).toBeUndefined();
			expect(result.findings.find((f) => /clean/i.test(f.title))).toBeUndefined();
			const note = result.findings.find((f) => f.title.startsWith('RBL not assessed'));
			expect(note!.metadata).toMatchObject({ inconclusive: true, errorKind: 'dns_error' });
			expect(note!.metadata).not.toHaveProperty('missingControl');
		});

		it('does not turn a secondary resolver refusal into a listing', async () => {
			// Primary answers empty for the Barracuda name; the secondary (Google DoH) answers 127.255.255.254.
			const zone = 'b.barracudacentral.org';
			let primaryCalls = 0;
			buildFetchMock({ ...mx });
			const base = globalThis.fetch as unknown as (i: string | URL | Request) => Promise<Response>;
			globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
				const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
				if (url.includes(zone)) {
					if (url.startsWith('https://dns.google/')) return Promise.resolve(aResponse(key(zone), ['127.255.255.254']));
					primaryCalls++;
				}
				return base(input);
			});
			const result = await run();
			expect(primaryCalls).toBeGreaterThan(0);
			expect(result.findings.find((f) => f.title.startsWith('Listed on'))).toBeUndefined();
		});
	});
});
