// SPDX-License-Identifier: BUSL-1.1
/**
 * /correlate over a FAKE IndexReader: the three signals, and above all the fail-closed reporting rule --
 * a signal the evidence could not settle is 'not-assessed', never 'absent'. A test that let a page-limited
 * miss read as 'absent' would be the defect the route exists to prevent.
 */

import { describe, expect, it } from 'vitest';
import { handleApiRequest } from '../api/handler';
import { CORRELATE_CANDIDATES, CORRELATE_PAGE_LIMIT, DEFAULT_WINDOW_SECONDS, MAX_WINDOW_SECONDS, correlateRows, parseCandidates, parseWindow } from '../api/correlate';
import { nameKey, siblingKey } from '../codec';
import type { CertDetails, IndexReader, NameObservation, ScanPage, SiblingObservation } from '../types';

const KEY = 'test-admin-key';
const META = {
	indexStartedAt: '2026-10-17T00:00:00.000Z',
	freshThrough: '2026-12-07T05:00:00.000Z',
	entriesBehind: 0,
	generation: 1,
};
const NOT_AFTER = 1_800_000_000;
/** 2026-10-20T09:46:40Z, the subject's issuance time; candidates are offset from it. */
const ISSUED = 1_792_000_000;

function details(serial: string, notBefore: number): CertDetails {
	return { notBefore, serial, keyType: 'ec', keyBits: 256, sigAlg: 'ecdsa-with-SHA384', sanCount: 2 };
}

function row(name: string, overrides: Partial<NameObservation> = {}): NameObservation {
	const k = nameKey(name);
	return {
		key: k.key,
		name: k.name,
		apex: name.split('.').slice(-2).join('.'),
		firstSeen: ISSUED,
		notAfter: NOT_AFTER,
		issuer: "Let's Encrypt R11",
		wildcard: k.wildcard,
		...overrides,
	};
}

function sibling(apex: string, other: string): SiblingObservation {
	return { key: siblingKey(apex, other), apex, sibling: other, firstSeen: ISSUED, notAfter: NOT_AFTER };
}

interface FakeOptions {
	/** Rows per domain scanned. A domain absent from the map scans empty. */
	rows?: Record<string, NameObservation[]>;
	/** Domains whose scan reports truncated. */
	truncate?: string[];
	siblings?: SiblingObservation[];
	meta?: Partial<Awaited<ReturnType<IndexReader['meta']>>>;
}

function fakeReader(options: FakeOptions = {}): IndexReader {
	return {
		async scan(domain, opts): Promise<ScanPage> {
			const names = options.rows?.[domain] ?? [];
			const truncated = options.truncate?.includes(domain) ?? false;
			expect(opts.limit).toBe(CORRELATE_PAGE_LIMIT);
			return { names, truncated, cursor: truncated ? 'next' : null };
		},
		async siblings() {
			return { siblings: options.siblings ?? [], truncated: false };
		},
		async meta() {
			return { ...META, ...options.meta };
		},
	};
}

interface CandidateBody {
	domain: string;
	names: number;
	truncated: boolean;
	sharedCertificate: { status: string; serials: string[]; reason?: string };
	siblingLink: { status: string; firstSeen: string | null; notAfter: string | null; apexCount?: number; reason?: string };
	coIssuance: { status: string; basis: string | null; nearestSeconds: number | null; withinWindow: boolean; subjectName: string | null; candidateName: string | null; reason?: string };
	sharedIssuers: string[];
}

interface CorrelateBody {
	domain?: string;
	window?: number;
	subject?: { domain: string; apex: string | null; names: number; truncated: boolean; certificateDetails: boolean };
	candidates?: CandidateBody[];
	truncated?: boolean;
	error?: string;
	coverage?: { historyWindow?: string; truncated?: boolean; entriesBehind?: number | null };
}

async function get(query: string, reader: IndexReader): Promise<{ status: number; body: CorrelateBody }> {
	const response = await handleApiRequest(
		new Request(`https://bv-ct-index/correlate?${query}`, { headers: { authorization: `Bearer ${KEY}` } }),
		{ CT_INDEX_ADMIN_KEY: KEY },
		{ reader },
	);
	return { status: response.status, body: await response.json<CorrelateBody>() };
}

describe('/correlate signals', () => {
	it('reports a shared certificate as observed, naming the serial both domains carry', async () => {
		const shared = details('055bf4de24ff381e55aa9eef77d338c94f9e', ISSUED);
		const reader = fakeReader({
			rows: {
				'shop.example': [row('shop.example', { details: shared })],
				'blog.example': [row('blog.example', { details: shared })],
			},
		});
		const { status, body } = await get('domain=shop.example&against=blog.example', reader);
		expect(status).toBe(200);
		expect(body.subject?.certificateDetails).toBe(true);
		expect(body.candidates?.[0]?.sharedCertificate).toEqual({
			status: 'observed',
			serials: ['055bf4de24ff381e55aa9eef77d338c94f9e'],
		});
	});

	it("says 'not-assessed', not 'absent', when neither side carries certificate details", async () => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')], 'b.example': [row('b.example')] } });
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.subject?.certificateDetails).toBe(false);
		expect(body.candidates?.[0]?.sharedCertificate.status).toBe('not-assessed');
		expect(body.candidates?.[0]?.sharedCertificate.reason).toBe('no-certificate-details');
	});

	it("says 'not-assessed' when both sides have serials that differ but a page limit was reached", async () => {
		const reader = fakeReader({
			rows: {
				'a.example': [row('a.example', { details: details('aa', ISSUED) })],
				'b.example': [row('b.example', { details: details('bb', ISSUED) })],
			},
			truncate: ['b.example'],
		});
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.candidates?.[0]?.sharedCertificate).toEqual({ status: 'not-assessed', serials: [], reason: 'page-limit-reached' });
		expect(body.truncated).toBe(true);
		expect(body.coverage?.truncated).toBe(true);
	});

	it("reports 'absent' only when both sides had serials and neither page was cut short", async () => {
		const reader = fakeReader({
			rows: {
				'a.example': [row('a.example', { details: details('aa', ISSUED) })],
				'b.example': [row('b.example', { details: details('bb', ISSUED) })],
			},
		});
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.candidates?.[0]?.sharedCertificate).toEqual({ status: 'absent', serials: [] });
	});

	it('finds a sibling link from the subject apex set, carrying the certificate window', async () => {
		const reader = fakeReader({
			rows: { 'www.a.example': [row('www.a.example')], 'b.example': [row('b.example')] },
			siblings: [sibling('a.example', 'b.example')],
		});
		const { body } = await get('domain=www.a.example&against=b.example', reader);
		expect(body.candidates?.[0]?.siblingLink).toEqual({
			status: 'observed',
			firstSeen: new Date(ISSUED * 1000).toISOString(),
			notAfter: new Date(NOT_AFTER * 1000).toISOString(),
		});
	});

	it('passes apexCount through on the sibling link, and leaves it undefined when the row predates it', async () => {
		const rows = { 'a.example': [row('a.example')], 'b.example': [row('b.example')] };
		const withCount = await get('domain=a.example&against=b.example', fakeReader({ rows, siblings: [{ ...sibling('a.example', 'b.example'), apexCount: 100 }] }));
		expect(withCount.body.candidates?.[0]?.siblingLink.apexCount).toBe(100);

		const without = await get('domain=a.example&against=b.example', fakeReader({ rows, siblings: [sibling('a.example', 'b.example')] }));
		expect(without.body.candidates?.[0]?.siblingLink.status).toBe('observed');
		expect(without.body.candidates?.[0]?.siblingLink.apexCount).toBeUndefined();
		expect(Object.keys(without.body.candidates![0]!.siblingLink)).not.toContain('apexCount');
	});

	it('matches a sibling row by the candidate apex when the candidate is a subdomain', async () => {
		const reader = fakeReader({
			rows: { 'a.example': [row('a.example')], 'mail.b.example': [row('mail.b.example')] },
			siblings: [sibling('a.example', 'b.example')],
		});
		const { body } = await get('domain=a.example&against=mail.b.example', reader);
		expect(body.candidates?.[0]?.siblingLink.status).toBe('observed');
	});

	it("reports an absent sibling row as 'absent'", async () => {
		const reader = fakeReader({
			rows: { 'a.example': [row('a.example')], 'b.example': [row('b.example')] },
			siblings: [sibling('a.example', 'other.example')],
		});
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.candidates?.[0]?.siblingLink.status).toBe('absent');
	});

	it('reports co-issuance within the window, naming the nearest pair and the gap in seconds', async () => {
		const reader = fakeReader({
			rows: {
				'a.example': [row('a.example', { firstSeen: ISSUED })],
				'b.example': [row('b.example', { firstSeen: ISSUED + 4 })],
			},
		});
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.window).toBe(DEFAULT_WINDOW_SECONDS);
		expect(body.candidates?.[0]?.coIssuance).toEqual({
			status: 'observed',
			basis: 'not-before-same-issuer',
			nearestSeconds: 4,
			withinWindow: true,
			subjectName: 'a.example',
			candidateName: 'b.example',
		});
	});

	it('takes the nearest pair across many rows on both sides, in either direction', async () => {
		const reader = fakeReader({
			rows: {
				'a.example': [row('a.example', { firstSeen: ISSUED }), row('x.a.example', { firstSeen: ISSUED + 5_000 })],
				'b.example': [row('b.example', { firstSeen: ISSUED + 9_000 }), row('y.b.example', { firstSeen: ISSUED + 5_002 })],
			},
		});
		const { body } = await get('domain=a.example&against=b.example&window=10', reader);
		expect(body.candidates?.[0]?.coIssuance.nearestSeconds).toBe(2);
		expect(body.candidates?.[0]?.coIssuance.subjectName).toBe('x.a.example');
		expect(body.candidates?.[0]?.coIssuance.candidateName).toBe('y.b.example');
		expect(body.candidates?.[0]?.coIssuance.withinWindow).toBe(true);
	});

	it("reports a co-issuance miss as 'absent' on full pages and 'not-assessed' on a cut-short page", async () => {
		const rows = {
			'a.example': [row('a.example', { firstSeen: ISSUED })],
			'b.example': [row('b.example', { firstSeen: ISSUED + 5_000 })],
		};
		const full = await get('domain=a.example&against=b.example', fakeReader({ rows }));
		expect(full.body.candidates?.[0]?.coIssuance.status).toBe('absent');
		expect(full.body.candidates?.[0]?.coIssuance.nearestSeconds).toBe(5_000);

		const cut = await get('domain=a.example&against=b.example', fakeReader({ rows, truncate: ['a.example'] }));
		expect(cut.body.candidates?.[0]?.coIssuance.status).toBe('not-assessed');
		expect(cut.body.candidates?.[0]?.coIssuance.reason).toBe('page-limit-reached');
	});

	it("keeps a co-issuance HIT measured even on a cut-short page, because unread rows can only sit closer", async () => {
		const reader = fakeReader({
			rows: { 'a.example': [row('a.example')], 'b.example': [row('b.example', { firstSeen: ISSUED + 1 })] },
			truncate: ['a.example', 'b.example'],
		});
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.candidates?.[0]?.coIssuance.status).toBe('observed');
	});

	it("says 'not-assessed' for co-issuance when a domain has no rows at all", async () => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')] } });
		const { body } = await get('domain=a.example&against=absent.example', reader);
		expect(body.candidates?.[0]?.names).toBe(0);
		expect(body.candidates?.[0]?.coIssuance).toEqual({
			status: 'not-assessed',
			basis: null,
			nearestSeconds: null,
			withinWindow: false,
			subjectName: null,
			candidateName: null,
			reason: 'no-rows',
		});
	});

	describe('co-issuance basis', () => {
		/** Two names issued 4 s apart by notBefore; only the fields under test differ between cases. */
		async function coIssuanceOf(subject: Partial<NameObservation>, candidate: Partial<NameObservation>) {
			const reader = fakeReader({
				rows: {
					'a.example': [row('a.example', { firstSeen: ISSUED, ...subject })],
					'b.example': [row('b.example', { firstSeen: ISSUED + 4, ...candidate })],
				},
			});
			const { body } = await get('domain=a.example&against=b.example', reader);
			return body.candidates![0]!.coIssuance;
		}

		it("measures on the log entry time when both sides carry it, even across two issuers", async () => {
			const signal = await coIssuanceOf(
				{ issuer: "Let's Encrypt R11", loggedAt: ISSUED + 1_000 },
				{ issuer: 'Google Trust Services WE1', loggedAt: ISSUED + 1_020 },
			);
			expect(signal.basis).toBe('log-entry');
			expect(signal.nearestSeconds).toBe(20);
		});

		it('does not take the log-entry basis when only one side carries loggedAt', async () => {
			const signal = await coIssuanceOf({ loggedAt: ISSUED + 1_000 }, {});
			expect(signal.basis).toBe('not-before-same-issuer');
			expect(signal.nearestSeconds).toBe(4);
		});

		it('falls back to notBefore when both sides share one non-empty issuer and carry no loggedAt', async () => {
			const signal = await coIssuanceOf({ issuer: 'DigiCert G2' }, { issuer: 'DigiCert G2' });
			expect(signal).toMatchObject({ status: 'observed', basis: 'not-before-same-issuer', nearestSeconds: 4 });
		});

		it("says 'not-assessed' when there is no loggedAt and the two issuers differ", async () => {
			const signal = await coIssuanceOf({ issuer: "Let's Encrypt R11" }, { issuer: 'Google Trust Services WE1' });
			expect(signal).toMatchObject({ status: 'not-assessed', basis: null, nearestSeconds: null, reason: 'issuance-clocks-not-comparable' });
		});

		it("says 'not-assessed' when there is no loggedAt and both issuers are empty", async () => {
			const signal = await coIssuanceOf({ issuer: '' }, { issuer: '' });
			expect(signal).toMatchObject({ status: 'not-assessed', basis: null, reason: 'issuance-clocks-not-comparable' });
		});

		it('compares notBefore only inside one issuer, never across the two', async () => {
			const reader = fakeReader({
				rows: {
					'a.example': [row('a.example', { firstSeen: ISSUED, issuer: 'CA One' }), row('x.a.example', { firstSeen: ISSUED + 9_000, issuer: 'CA Two' })],
					'b.example': [row('b.example', { firstSeen: ISSUED + 3, issuer: 'CA Three' }), row('y.b.example', { firstSeen: ISSUED + 9_100, issuer: 'CA Two' })],
				},
			});
			const { body } = await get('domain=a.example&against=b.example&window=10', reader);
			const signal = body.candidates![0]!.coIssuance;
			// 100s, the gap within the one shared issuer (CA Two) -- NOT the 3s gap between 'CA One' and
			// 'CA Three', which is two clocks with two backdating offsets and must never be compared.
			expect(signal.nearestSeconds).toBe(100);
			expect(signal.basis).toBe('not-before-same-issuer');
			// Three issuers are in play and only one is shared, so the rows on the other two could not be
			// compared at all: a miss over part of the population is 'not-assessed', never a measured 'absent'.
			expect(signal.status).toBe('not-assessed');
			expect(signal.reason).toBe('issuance-population-incomplete');
		});

		it('reports a measured absent when ONE issuer covers every row on both sides', async () => {
			// The same shape as above with the unshared issuers removed: now the whole population was compared,
			// so the miss is evidence. This is the pair that proves the rule above is about scope, not the gap.
			const reader = fakeReader({
				rows: {
					'a.example': [row('a.example', { firstSeen: ISSUED, issuer: 'CA Two' })],
					'b.example': [row('b.example', { firstSeen: ISSUED + 100, issuer: 'CA Two' })],
				},
			});
			const { body } = await get('domain=a.example&against=b.example&window=10', reader);
			const signal = body.candidates![0]!.coIssuance;
			expect(signal.nearestSeconds).toBe(100);
			expect(signal.basis).toBe('not-before-same-issuer');
			expect(signal.status).toBe('absent');
			expect(signal.reason).toBeUndefined();
		});
	});

	it('lists only the issuers both sides carry', async () => {
		const reader = fakeReader({
			rows: {
				'a.example': [row('a.example', { issuer: "Let's Encrypt R11" }), row('x.a.example', { issuer: 'Google Trust Services WE1' })],
				'b.example': [row('b.example', { issuer: 'Google Trust Services WE1' }), row('y.b.example', { issuer: 'DigiCert G2' })],
			},
		});
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.candidates?.[0]?.sharedIssuers).toEqual(['Google Trust Services WE1']);
	});

	it('compares several candidates in one answer, in the order given', async () => {
		const reader = fakeReader({
			rows: { 'a.example': [row('a.example')], 'b.example': [row('b.example')], 'c.example': [row('c.example')] },
		});
		const { body } = await get('domain=a.example&against=b.example,c.example', reader);
		expect(body.candidates?.map((candidate) => candidate.domain)).toEqual(['b.example', 'c.example']);
	});
});

describe('/correlate requests', () => {
	it('answers 400 for a missing, empty, overlong or self-referential candidate list', async () => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')] } });
		for (const query of [
			'domain=a.example',
			'domain=a.example&against=',
			'domain=a.example&against=,,',
			'domain=a.example&against=a.example',
			'domain=a.example&against=not a hostname',
			`domain=a.example&against=${['b', 'c', 'd', 'e', 'f'].map((label) => `${label}.example`).join(',')}`,
		]) {
			const { status, body } = await get(query, reader);
			expect({ query, status }).toEqual({ query, status: 400 });
			expect(body.error).toMatch(/^invalid_request: /);
		}
	});

	it('answers 400 for a window that is not whole seconds or is above the cap', async () => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')] } });
		for (const window of ['-1', '1.5', 'sixty', `${MAX_WINDOW_SECONDS + 1}`]) {
			const { status } = await get(`domain=a.example&against=b.example&window=${encodeURIComponent(window)}`, reader);
			expect({ window, status }).toEqual({ window, status: 400 });
		}
	});

	it('accepts a zero window, which asks for issuance in the same second', async () => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')], 'b.example': [row('b.example')] } });
		const { status, body } = await get('domain=a.example&against=b.example&window=0', reader);
		expect(status).toBe(200);
		expect(body.window).toBe(0);
		expect(body.candidates?.[0]?.coIssuance.withinWindow).toBe(true);
	});

	it('validates before reading: a bad request never touches the reader', async () => {
		let reads = 0;
		const counting: IndexReader = {
			async scan() {
				reads++;
				return { names: [], truncated: false, cursor: null };
			},
			async siblings() {
				reads++;
				return { siblings: [], truncated: false };
			},
			async meta() {
				return META;
			},
		};
		await get('domain=a.example&against=a.example', counting);
		expect(reads).toBe(0);
	});

	it('answers 503, not an empty 200, when the index was never populated', async () => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')] }, meta: { indexStartedAt: null } });
		const { status, body } = await get('domain=a.example&against=b.example', reader);
		expect(status).toBe(503);
		expect(body.error).toBe('index_not_ready');
	});

	it('answers 503 when a read faults', async () => {
		const faulty: IndexReader = {
			async scan() {
				throw new Error('R2 is unwell');
			},
			async siblings() {
				return { siblings: [], truncated: false };
			},
			async meta() {
				return META;
			},
		};
		const { status, body } = await get('domain=a.example&against=b.example', faulty);
		expect(status).toBe(503);
		expect(body.error).toBe('ct_index_unavailable');
	});

	it('requires a bearer, and refuses a method other than GET', async () => {
		const reader = fakeReader();
		const unauthenticated = await handleApiRequest(
			new Request('https://bv-ct-index/correlate?domain=a.example&against=b.example'),
			{ CT_INDEX_ADMIN_KEY: KEY },
			{ reader },
		);
		expect(unauthenticated.status).toBe(401);
		const posted = await handleApiRequest(
			new Request('https://bv-ct-index/correlate?domain=a.example&against=b.example', {
				method: 'POST',
				headers: { authorization: `Bearer ${KEY}` },
			}),
			{ CT_INDEX_ADMIN_KEY: KEY },
			{ reader },
		);
		expect(posted.status).toBe(405);
	});

	it.each([null, 0, 500])('preserves forward-from coverage and backlog %s even with recent writes', async (entriesBehind) => {
		const reader = fakeReader({ rows: { 'a.example': [row('a.example')], 'b.example': [row('b.example')] }, meta: { entriesBehind } });
		const { body } = await get('domain=a.example&against=b.example', reader);
		expect(body.coverage?.historyWindow).toBe('forward-from');
		expect(body.coverage?.entriesBehind).toBe(entriesBehind);
	});
});

describe('correlate parameter helpers', () => {
	const parseDomain = (value: string | null) => (value !== null && /^[a-z0-9.-]+$/.test(value) ? value : null);

	it('deduplicates candidates and keeps the first occurrence', () => {
		expect(parseCandidates('b.example, c.example ,b.example', 'a.example', parseDomain)).toEqual(['b.example', 'c.example']);
	});

	it(`takes at most ${CORRELATE_CANDIDATES} candidates after deduplication`, () => {
		const five = ['b', 'c', 'd', 'e', 'f'].map((label) => `${label}.example`).join(',');
		expect(() => parseCandidates(five, 'a.example', parseDomain)).toThrow(RangeError);
		// Five entries that reduce to four distinct names are refused on the raw count, before deduplication.
		expect(() => parseCandidates('b.example,b.example,c.example,d.example,e.example', 'a.example', parseDomain)).toThrow(RangeError);
	});

	it('defaults the window and accepts the cap', () => {
		expect(parseWindow(null)).toBe(DEFAULT_WINDOW_SECONDS);
		expect(parseWindow(` ${MAX_WINDOW_SECONDS} `)).toBe(MAX_WINDOW_SECONDS);
	});
});

describe('correlateRows is pure', () => {
	it('settles every signal without a reader, and reports the subject apex', () => {
		const report = correlateRows(
			'www.a.example',
			{ names: [row('www.a.example', { details: details('aa', ISSUED) })], truncated: false },
			[sibling('a.example', 'b.example')],
			[{ domain: 'b.example', rows: { names: [row('b.example', { details: details('aa', ISSUED) })], truncated: false } }],
			DEFAULT_WINDOW_SECONDS,
		);
		expect(report.subject.apex).toBe('a.example');
		expect(report.candidates[0]?.sharedCertificate.status).toBe('observed');
		expect(report.candidates[0]?.siblingLink.status).toBe('observed');
		expect(report.candidates[0]?.coIssuance.status).toBe('observed');
	});

	it("says 'not-assessed' for the sibling link when the subject has no registrable apex", () => {
		const report = correlateRows(
			'govt.nz',
			{ names: [row('govt.nz')], truncated: false },
			[],
			[{ domain: 'b.example', rows: { names: [row('b.example')], truncated: false } }],
			DEFAULT_WINDOW_SECONDS,
		);
		expect(report.subject.apex).toBe(null);
		expect(report.candidates[0]?.siblingLink).toEqual({ status: 'not-assessed', firstSeen: null, notAfter: null, reason: 'subject-has-no-apex' });
	});
});
