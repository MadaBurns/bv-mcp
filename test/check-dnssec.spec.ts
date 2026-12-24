import { describe, it, expect, afterEach, vi } from 'vitest';
import { RecordType } from '../src/lib/dns';
import { setupFetchMock, createDohResponse, mockFetchError, servfailResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

function mockDnssecResponses(adFlag: boolean, hasDnskey = true, hasDs = true) {
	const fetchMock = vi.fn().mockImplementation((url: string) => {
		const typeMatch = url.match(/type=([^&]+)/);
		const type = typeMatch ? typeMatch[1] : '';
		if (type === 'A') {
			return Promise.resolve(
				createDohResponse(
					[{ name: 'example.com', type: 1 }],
					[{ name: 'example.com', type: RecordType.A, TTL: 300, data: '93.184.216.34' }],
					{ ad: adFlag },
				),
			);
		}
		if (type === 'DNSKEY') {
			const answers = hasDnskey ? [{ name: 'example.com', type: RecordType.DNSKEY, TTL: 300, data: '257 3 13 mdsswUyr3DPW...' }] : [];
			return Promise.resolve(createDohResponse([{ name: 'example.com', type: 48 }], answers));
		}
		if (type === 'DS') {
			const answers = hasDs ? [{ name: 'example.com', type: RecordType.DS, TTL: 300, data: '12345 13 2 abc123...' }] : [];
			return Promise.resolve(createDohResponse([{ name: 'example.com', type: 43 }], answers));
		}
		return Promise.resolve(createDohResponse([], []));
	});
	globalThis.fetch = fetchMock;
	return fetchMock;
}

afterEach(() => restore());

describe('checkDnssec', () => {
	async function run(domain = 'example.com') {
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		return checkDnssec(domain);
	}

	it('should return info finding when DNSSEC is fully valid (AD=true)', async () => {
		mockDnssecResponses(true, true, true);
		const result = await run();
		expect(result.category).toBe('dnssec');
		expect(result.findings[0].severity).toBe('info');
		// With DNSKEY records present, algorithm audit produces a modern algorithm info finding
		expect(result.findings[0].title).toMatch(/Modern DNSSEC algorithm/i);
	});

	it('marks the category inconclusive (not a scored deficiency) when the DNS query fails transiently', async () => {
		// A thrown AD-probe is a transient resolver failure — excluded from scoring (checkStatus
		// 'error') with an info-only "not assessed" finding, not a scored medium deficiency.
		mockFetchError();
		const r = await run();
		expect(r.checkStatus).toBe('error');
		const f = r.findings.find((f) => f.title.includes('not assessed'));
		expect(f).toBeDefined();
		expect(f!.severity).toBe('info');
	});

	it('treats AD=true without DNSKEY/DS as unsigned instead of a validated pass', async () => {
		mockDnssecResponses(true, false, false);
		const r = await run();

		expect(r.findings.some((f) => f.title === 'DNSSEC not enabled' && f.severity === 'high')).toBe(true);
		expect(r.findings.some((f) => f.title === 'DNSSEC enabled and validated')).toBe(false);
		expect(r.findings.some((f) => f.title === 'DNSSEC inherited from TLD')).toBe(false);
		expect(r.score).toBe(60);
		expect(r.recordPresent).toBe(false);
		expect(r.controlPresent).toBe(false);
	});
	it('returns info finding when DnsQueryError escapes checkDNSSEC', async () => {
		// Defense-in-depth: tested via dedicated check-dnssec-catch.spec.ts
		// which uses hoisted vi.mock to replace @blackveil/dns-checks.
		// Here we verify the function doesn't crash on DNS network errors.
		mockFetchError();
		const result = await run();
		expect(result.category).toBe('dnssec');
		expect(result.findings.length).toBeGreaterThan(0);
	});
});

describe('DNSSEC finding consolidation', () => {
	async function run(domain = 'example.com') {
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		return checkDnssec(domain);
	}

	it('emits single HIGH finding (penalty decoupled to 40) when DNSSEC is fully absent', async () => {
		// AD=false, no DNSKEY, no DS. NIST SP 800-81r3 / RFC 9364: unsigned public zone
		// is near-failing. Severity is `high` (one of several integrity controls, not a
		// sole baseline), but the score penalty is decoupled to 40 via penaltyOverride →
		// category 60, the heavier deduction the prior `critical` label carried.
		mockDnssecResponses(false, false, false);
		const result = await run();
		const nonInfoFindings = result.findings.filter((f) => f.severity !== 'info');
		expect(nonInfoFindings).toHaveLength(1);
		expect(nonInfoFindings[0].severity).toBe('high');
		expect(nonInfoFindings[0].metadata?.penaltyOverride).toBe(40);
		expect(nonInfoFindings[0].title).toBe('DNSSEC not enabled');
		expect(result.score).toBe(60);
	});

	it('emits a graded HIGH island finding when DNSKEY is present without a parent DS', async () => {
		// AD=false, DNSKEY present, no DS
		mockDnssecResponses(false, true, false);
		const result = await run();
		expect(result.findings.some((f) => f.title === 'DNSSEC island of trust' && f.severity === 'high')).toBe(true);
		expect(result.score).toBe(60);
		expect(result.findings.some((f) => f.metadata?.missingControl === true)).toBe(false);
	});

	it('does NOT add tld_inherited finding when chain-of-trust is incomplete', async () => {
		// AD=false, DNSKEY present, no DS — domain-operator-configured but broken, not TLD-inherited
		mockDnssecResponses(false, true, false);
		const result = await run();
		const spuriousFinding = result.findings.find((f) => f.title === 'DNSSEC inherited from TLD');
		expect(spuriousFinding).toBeUndefined();
	});

	it('abstains (no missingControl "chain of trust incomplete") when DS answers but DNSKEY SERVFAILs (SQ-279)', async () => {
		// A DNSSEC-bogus zone typically SERVFAILs its DNSKEY. That is HTTP 200 with an empty
		// Answer, so the DNSKEY probe used to read as "absent" beside a published DS.
		const inner = mockDnssecResponses(true, false, true);
		globalThis.fetch = vi.fn().mockImplementation((url: string) => {
			if (/type=(DNSKEY|48)\b/.test(url)) return Promise.resolve(servfailResponse('example.com', 48));
			return inner(url);
		});
		const result = await run();
		expect(result.checkStatus).toBe('error');
		expect(result.partial).toBe(true);
		expect(result.findings.some((f) => f.title === 'DNSSEC chain of trust incomplete')).toBe(false);
		expect(result.findings.some((f) => f.metadata?.missingControl === true)).toBe(false);
	});

	it('abstains instead of reporting "DNSSEC not enabled" when DNSKEY and DS both SERVFAIL (SQ-279)', async () => {
		const inner = mockDnssecResponses(false, false, false);
		globalThis.fetch = vi.fn().mockImplementation((url: string) => {
			if (/type=(DNSKEY|48|DS|43)\b/.test(url)) return Promise.resolve(servfailResponse('example.com', 48));
			return inner(url);
		});
		const result = await run();
		expect(result.checkStatus).toBe('error');
		expect(result.findings.some((f) => f.title === 'DNSSEC not enabled')).toBe(false);
	});

	it('emits HIGH when DNSKEY+DS are present and no resolver will answer for the zone', async () => {
		const published = mockDnssecResponses(false, true, true);
		globalThis.fetch = vi.fn((url: string) =>
			url.includes('type=A&') || url.endsWith('type=A') ? Promise.resolve(servfailResponse('example.com', 1)) : published(url),
		) as unknown as typeof fetch;
		const result = await run();
		expect(result.findings.some((f) => f.title === 'DNSSEC validation failing' && f.severity === 'high')).toBe(true);
	});
});

describe('checkDnssec — dnssecSource detection', () => {
	it('does not claim TLD-inherited protection when AD=true but DNSKEY/DS are absent', async () => {
		mockDnssecResponses(true, false, false);
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');
		const inheritedFinding = result.findings.find((f) => f.title === 'DNSSEC inherited from TLD');
		expect(inheritedFinding).toBeUndefined();
		expect(result.findings.some((f) => f.metadata?.dnssecSource === 'tld_inherited')).toBe(false);
	});

	it('tags domain_configured when both DNSKEY and DS records are present', async () => {
		const fetchMock = mockDnssecResponses(true, true, true);
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');
		const tldFinding = result.findings.find((f) => f.title === 'DNSSEC inherited from TLD');
		expect(tldFinding).toBeUndefined();
		// Source should be domain_configured somewhere in findings metadata
		const hasDomainConfigured = result.findings.some((f) => f.metadata?.dnssecSource === 'domain_configured');
		expect(hasDomainConfigured).toBe(true);
		// Source attribution must reuse the canonical check's evidence rather than
		// perform a second DNSKEY/DS read that can race or partially fail.
		expect(fetchMock.mock.calls.filter(([url]) => String(url).includes('type=DNSKEY'))).toHaveLength(1);
		expect(fetchMock.mock.calls.filter(([url]) => String(url).includes('type=DS'))).toHaveLength(1);
	});

	it('does not tag the inherited-posture attribution finding as domain_configured', async () => {
		mockDnssecResponses(true, true, true);
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('app.example.com', undefined, {
			scannedLabel: 'app.example.com',
			registrableDomain: 'example.com',
			isApex: false,
			zoneApex: 'example.com',
			apexNsRecords: ['ns1.example.com'],
			delegationStatus: 'inherited',
		});
		const inheritedPosture = result.findings.find((f) => f.title === 'DNSSEC posture inherited from zone apex');

		expect(inheritedPosture).toBeDefined();
		expect(inheritedPosture?.metadata?.dnssecSource).toBeUndefined();
		expect(result.findings.some((f) => f !== inheritedPosture && f.metadata?.dnssecSource === 'domain_configured')).toBe(true);
	});

	it('does not add dnssecSource metadata when DNSSEC is fully absent', async () => {
		// AD=false, no DNSKEY, no DS — base result will contain 'DNSSEC not enabled'
		mockDnssecResponses(false, false, false);
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');
		const hasSourceMeta = result.findings.some((f) => f.metadata?.dnssecSource !== undefined);
		expect(hasSourceMeta).toBe(false);
	});
});

describe('checkDnssec — transport-level failure', () => {
	it("returns checkStatus='error' when DNS transport fails entirely", async () => {
		const { restore } = setupFetchMock();
		globalThis.fetch = vi.fn().mockRejectedValue(new TypeError('network down'));
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');
		expect(result.checkStatus).toBe('error');
		// Should not misreport as "not configured"
		expect(result.findings.some((f) => (f.title ?? '').toLowerCase().includes('not configured'))).toBe(false);
		restore();
	});
});

describe('checkDnssec — AD flag confirmation probe', () => {
	/**
	 * Helper that mocks primary Cloudflare DoH responses AND a separate Google DoH
	 * response for the AD confirmation probe. Google calls are identified by URL
	 * prefix `https://dns.google/resolve`.
	 */
	function mockDnssecWithGoogleConfirmation(opts: {
		primaryAd: boolean;
		hasDnskey?: boolean;
		hasDs?: boolean;
		googleAd?: boolean;
		googleThrows?: boolean;
		googleStatus?: number;
	}) {
		const { primaryAd, hasDnskey = true, hasDs = true, googleAd = true, googleThrows = false, googleStatus } = opts;

		globalThis.fetch = vi.fn().mockImplementation((url: string) => {
			// Google DoH confirmation probe
			if (typeof url === 'string' && url.startsWith('https://dns.google/resolve')) {
				if (googleThrows) {
					return Promise.reject(new Error('Google DoH timeout'));
				}
				if (googleStatus !== undefined && googleStatus >= 400) {
					return Promise.resolve(new Response('rate limited', { status: googleStatus }));
				}
				return Promise.resolve(
					createDohResponse(
						[{ name: 'example.com', type: 1 }],
						[{ name: 'example.com', type: RecordType.A, TTL: 300, data: '93.184.216.34' }],
						{ ad: googleAd },
					),
				);
			}

			// Primary Cloudflare DoH responses
			const typeMatch = url.match(/type=([^&]+)/);
			const type = typeMatch ? typeMatch[1] : '';
			if (type === 'A') {
				return Promise.resolve(
					createDohResponse(
						[{ name: 'example.com', type: 1 }],
						[{ name: 'example.com', type: RecordType.A, TTL: 300, data: '93.184.216.34' }],
						{ ad: primaryAd },
					),
				);
			}
			if (type === 'DNSKEY') {
				const answers = hasDnskey ? [{ name: 'example.com', type: RecordType.DNSKEY, TTL: 300, data: '257 3 13 mdsswUyr3DPW...' }] : [];
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 48 }], answers));
			}
			if (type === 'DS') {
				const answers = hasDs ? [{ name: 'example.com', type: RecordType.DS, TTL: 300, data: '12345 13 2 abc123...' }] : [];
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 43 }], answers));
			}
			if (type === 'NSEC3PARAM') {
				return Promise.resolve(createDohResponse([{ name: 'example.com', type: 50 }], []));
			}
			return Promise.resolve(createDohResponse([], []));
		});
	}

	it('resolves AD flap when Google confirms AD=true', async () => {
		// Primary says AD=false with DNSKEY+DS, but Google says AD=true
		mockDnssecWithGoogleConfirmation({ primaryAd: false, hasDnskey: true, hasDs: true, googleAd: true });
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');

		const validationFailing = result.findings.find((f) => f.title === 'DNSSEC validation failing');
		expect(validationFailing).toBeUndefined();
		expect(result.score).toBeGreaterThan(75);
	});

	it('does not call a zone broken when it resolves on both resolvers without the AD flag', async () => {
		mockDnssecWithGoogleConfirmation({ primaryAd: false, hasDnskey: true, hasDs: true, googleAd: false });
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');

		expect(result.findings[0].title).toBe('DNSSEC not assessed');
		expect(result.findings.some((f) => f.title === 'DNSSEC validation failing')).toBe(false);
		expect(result).toMatchObject({ checkStatus: 'error', partial: true, score: 0 });
	});

	/**
	 * ⚠️ #1065 — these two cases previously asserted the OPPOSITE: that a failed confirmation
	 * probe preserved the high-severity "DNSSEC validation failing" finding. That encoded the
	 * defect. The probe exists precisely because a lone AD=false reading is untrustworthy, so
	 * when the second opinion never arrives there is no trustworthy reading to score — the
	 * category must abstain (checkStatus 'error', excluded and renormalized) rather than keep a
	 * Core-tier penalty on a possibly correctly-signed zone.
	 */
	it('abstains instead of penalizing when the Google AD probe throws', async () => {
		mockDnssecWithGoogleConfirmation({ primaryAd: false, hasDnskey: true, hasDs: true, googleThrows: true });
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');

		expect(result.checkStatus).toBe('error');
		expect(result.partial).toBe(true);
		expect(result.findings.find((f) => f.title === 'DNSSEC validation failing')).toBeUndefined();
		const notAssessed = result.findings.find((f) => f.title === 'DNSSEC not assessed');
		expect(notAssessed).toBeDefined();
		expect(notAssessed!.severity).toBe('info');
		expect(notAssessed!.metadata?.errorKind).toBe('transport_error');
	});

	it('abstains instead of penalizing when the Google AD probe returns a non-2xx status', async () => {
		// Previously uncovered: a 429/5xx took the same silent `return false` path as a real AD=false.
		mockDnssecWithGoogleConfirmation({ primaryAd: false, hasDnskey: true, hasDs: true, googleStatus: 429 });
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('example.com');

		expect(result.checkStatus).toBe('error');
		expect(result.findings.find((f) => f.title === 'DNSSEC validation failing')).toBeUndefined();
		expect(result.findings.find((f) => f.title === 'DNSSEC not assessed')).toBeDefined();
	});

	it('does not fire AD confirmation probe when no DNSKEY/DS records exist', async () => {
		// AD=false, no DNSKEY, no DS — should never fire the AD confirmation probe
		mockDnssecResponses(false, false, false);
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		await checkDnssec('example.com');

		// The AD confirmation probe queries Google DoH with type=A specifically.
		// Other Google calls (secondary resolver for DNSKEY/DS empty confirmation) are expected.
		const fetchMock = globalThis.fetch as ReturnType<typeof vi.fn>;
		const adProbeCalls = fetchMock.mock.calls.filter(
			(call: unknown[]) => typeof call[0] === 'string' && call[0].startsWith('https://dns.google/resolve') && call[0].includes('type=A'),
		);
		expect(adProbeCalls).toHaveLength(0);
	});
});

describe('checkDnssec — second opinion before a broken verdict', () => {
	const KEY = '257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==';
	type Reply = { status?: number; ad?: boolean; records?: string[] } | 'down';
	type Resolver = Record<'A' | 'DNSKEY' | 'DS', Reply>;
	const NUMBER = { A: 1, DNSKEY: 48, DS: 43 } as const;
	const DS: Reply = { records: ['12345 13 2 abc123'] };
	const RESOLVES: Reply = { records: ['192.0.2.1'] };
	const VALIDATED: Reply = { records: ['192.0.2.1'], ad: true };
	const REFUSED: Reply = { status: 2 };

	function mockResolvers(cloudflare: Resolver, google: Resolver) {
		const fetchMock = vi.fn(async (input: string) => {
			const url = new URL(input);
			const type = url.searchParams.get('type') as keyof Resolver;
			const reply = (url.hostname === 'dns.google' ? google : cloudflare)[type] ?? { records: [] };
			if (reply === 'down') throw new Error('unreachable');
			const answers = (reply.records ?? []).map((data) => ({ name: 'example.com', type: NUMBER[type], TTL: 300, data }));
			return createDohResponse([{ name: 'example.com', type: NUMBER[type] ?? 0 }], answers, {
				ad: reply.ad ?? false,
				status: reply.status ?? 0,
			});
		});
		globalThis.fetch = fetchMock as unknown as typeof fetch;
		return fetchMock;
	}

	/** The options a full scan passes: the transport's own empty-answer confirmation is off. */
	async function runAsScan() {
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		return checkDnssec('example.com', { skipSecondaryConfirmation: true, retries: 0, queryCache: new Map() }, {
			zoneApex: 'example.com',
			isApex: true,
			delegationStatus: 'apex',
			scannedLabel: 'example.com',
		} as never);
	}

	it('keeps the score when only the first resolver misses the DNSKEY', async () => {
		mockResolvers({ A: RESOLVES, DNSKEY: { records: [] }, DS }, { A: VALIDATED, DNSKEY: { records: [KEY] }, DS });
		const result = await runAsScan();
		expect(result.findings.some((f) => f.title === 'DNSSEC chain of trust incomplete')).toBe(false);
		expect(result.checkStatus).not.toBe('error');
		expect(result.controlPresent).toBe(true);
		expect(result.score).toBeGreaterThan(75);
	});

	it('scores 0 when both resolvers see a DS and no DNSKEY', async () => {
		mockResolvers({ A: RESOLVES, DNSKEY: { records: [] }, DS }, { A: REFUSED, DNSKEY: { records: [] }, DS });
		const result = await runAsScan();
		expect(result.findings.some((f) => f.title === 'DNSSEC chain of trust incomplete')).toBe(true);
		expect(result.checkStatus).not.toBe('error');
		expect(result.score).toBe(0);
	});

	it.each([
		['does not answer', 'down' as Reply],
		['answers SERVFAIL', REFUSED],
	])('leaves DNSSEC out of the score when the second resolver %s', async (_name, second) => {
		mockResolvers({ A: RESOLVES, DNSKEY: { records: [] }, DS }, { A: VALIDATED, DNSKEY: second, DS });
		expect(await runAsScan()).toMatchObject({ checkStatus: 'error', partial: true, score: 0 });
	});

	it('scores 0 when neither resolver will resolve a zone that publishes DS and DNSKEY', async () => {
		const zone: Resolver = { A: REFUSED, DNSKEY: { records: [KEY] }, DS };
		mockResolvers(zone, zone);
		const result = await runAsScan();
		expect(result.findings.some((f) => f.title === 'DNSSEC validation failing')).toBe(true);
		expect(result.checkStatus).not.toBe('error');
		expect(result.score).toBe(0);
	});

	it.each([
		['first', RESOLVES, REFUSED],
		['second', REFUSED, RESOLVES],
	])('does not call a zone broken when only the %s resolver answers for it', async (_name, first, second) => {
		const keys = { DNSKEY: { records: [KEY] }, DS };
		mockResolvers({ A: first, ...keys }, { A: second, ...keys });
		expect(await runAsScan()).toMatchObject({ checkStatus: 'error', partial: true });
	});

	it('still reports a deprecated algorithm on a zone it does not score', async () => {
		const zone: Resolver = { A: RESOLVES, DNSKEY: { records: ['257 3 1 AwEAAaetidLzsKWUt4swWR8yu0wPHPiUi8LU'] }, DS };
		mockResolvers(zone, zone);
		const result = await runAsScan();
		expect(result.checkStatus).toBe('error');
		expect(result.findings.some((f) => /deprecated/i.test(f.title))).toBe(true);
	});

	it('double-checks the zone apex for a name that inherits its DNSSEC', async () => {
		const fetchMock = mockResolvers({ A: RESOLVES, DNSKEY: { records: [] }, DS }, { A: VALIDATED, DNSKEY: { records: [KEY] }, DS });
		const { checkDnssec } = await import('../src/tools/check-dnssec');
		const result = await checkDnssec('www.example.com', { skipSecondaryConfirmation: true, retries: 0, queryCache: new Map() }, {
			zoneApex: 'example.com',
			isApex: false,
			delegationStatus: 'inherited',
			scannedLabel: 'www.example.com',
		} as never);
		expect(result.controlPresent).toBe(true);
		expect(result.score).toBeGreaterThan(75);
		const asked = fetchMock.mock.calls.map(([url]) => new URL(url)).filter((url) => url.hostname === 'dns.google');
		expect(new Set(asked.map((url) => url.searchParams.get('name')))).toEqual(new Set(['example.com']));
	});

	it('asks no second resolver about an unsigned zone', async () => {
		const unsigned: Resolver = { A: RESOLVES, DNSKEY: { records: [] }, DS: { records: [] } };
		const fetchMock = mockResolvers(unsigned, unsigned);
		expect((await runAsScan()).score).toBe(60);
		expect(fetchMock.mock.calls.some(([url]) => url.startsWith('https://dns.google/'))).toBe(false);
	});
});
