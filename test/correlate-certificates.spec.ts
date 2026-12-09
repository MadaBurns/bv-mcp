// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it, vi } from 'vitest';
import { handleToolsList } from '../src/handlers/tools';
import { correlateCertificates, formatCertificateCorrelation, checkCorrelationRequest } from '../src/tools/correlate-certificates';

const SIGNALS = ['sharedCertificate', 'siblingLink', 'coIssuance'] as const;

function indexAnswer(domains: string[]) {
	return {
		domain: 'shop.example.com',
		window: 60,
		subject: { domain: 'shop.example.com', apex: 'example.com', names: 3, truncated: false, certificateDetails: true },
		candidates: domains.map((domain) => ({
			domain,
			names: 2,
			truncated: false,
			sharedCertificate: { status: 'observed', serials: ['0a1b'] },
			siblingLink: { status: 'absent', firstSeen: null, notAfter: null },
			coIssuance: {
				status: 'not-assessed',
				nearestSeconds: null,
				withinWindow: false,
				subjectName: null,
				candidateName: null,
				basis: null,
				reason: 'issuance-clocks-not-comparable',
			},
			sharedIssuers: ['R11'],
		})),
		timedOut: false,
		cached: false,
		truncated: false,
		coverage: { indexStartedAt: '2026-10-17T00:00:00.000Z', freshThrough: '2026-12-09T00:00:00.000Z' },
	};
}

function binding(body: unknown, status = 200) {
	const spy = vi.fn(async () => Response.json(body, { status }));
	return { fetch: spy as unknown as typeof globalThis.fetch, spy };
}

describe('correlateCertificates', () => {
	it('asks the index for the pair and returns each signal as the index reported it', async () => {
		const { fetch, spy } = binding(indexAnswer(['blog.example.org']));
		const result = await correlateCertificates('shop.example.com', ['blog.example.org'], { fetch }, 'tok', { windowSeconds: 120 });
		const [url, init] = spy.mock.calls[0] as unknown as [string, RequestInit];
		expect(new URL(url).pathname).toBe('/correlate');
		expect(Object.fromEntries(new URL(url).searchParams)).toEqual({
			domain: 'shop.example.com',
			against: 'blog.example.org',
			window: '120',
		});
		expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
		expect(result.status).toBe('ok');
		const [one] = result.candidates;
		expect(one!.sharedCertificate).toMatchObject({ status: 'observed', serials: ['0a1b'] });
		expect(one!.siblingLink.status).toBe('absent');
		expect(one!.coIssuance).toMatchObject({ status: 'not-assessed', reason: 'issuance-clocks-not-comparable' });
	});

	it('joins up to four candidates and leaves the window to the index when none is given', async () => {
		const names = ['a.example.org', 'b.example.org', 'c.example.org', 'd.example.org'];
		const { fetch, spy } = binding(indexAnswer(names));
		const result = await correlateCertificates('shop.example.com', names, { fetch }, undefined, {});
		const [url] = spy.mock.calls[0] as unknown as [string];
		expect(new URL(url).searchParams.get('against')).toBe(names.join(','));
		expect(new URL(url).searchParams.has('window')).toBe(false);
		expect(result.candidates.map((c) => c.domain)).toEqual(names);
	});

	it.each([
		['an unbound index', undefined, 'not bound'],
		['an HTTP failure', binding({ error: 'ct_index_unavailable' }, 503), '503'],
		['a thrown fetch', { fetch: (async () => Promise.reject(new Error('x'))) as unknown as typeof fetch }, 'could not be reached'],
		['a body without candidates', binding({ subject: {} }), 'not trusted'],
		[
			'a signal with an unknown status',
			binding({ ...indexAnswer(['b.example.org']), candidates: [{ domain: 'b.example.org', sharedCertificate: { status: 'maybe' } }] }),
			'not trusted',
		],
	])('reports not-assessed for every signal, never absent, on %s', async (_label, certstream, reason) => {
		const result = await correlateCertificates('shop.example.com', ['b.example.org', 'c.example.org'], certstream, undefined, {});
		expect(result.status).toBe('unavailable');
		expect(result.reason).toContain(reason);
		expect(result.candidates.map((c) => c.domain)).toEqual(['b.example.org', 'c.example.org']);
		for (const candidate of result.candidates) {
			for (const signal of SIGNALS) {
				expect(candidate[signal].status, `${candidate.domain} ${signal}`).toBe('not-assessed');
				expect(candidate[signal].reason, `${candidate.domain} ${signal}`).toBe('index-unavailable');
			}
		}
	});

	it('fills a candidate the index left out with not-assessed rather than dropping or clearing it', async () => {
		const { fetch } = binding(indexAnswer(['b.example.org']));
		const result = await correlateCertificates('shop.example.com', ['b.example.org', 'c.example.org'], { fetch }, undefined, {});
		const missing = result.candidates.find((c) => c.domain === 'c.example.org')!;
		expect(missing.sharedCertificate.status).toBe('not-assessed');
		expect(missing.siblingLink.status).toBe('not-assessed');
		expect(missing.coIssuance.status).toBe('not-assessed');
	});

	it('passes a 400 from the index on as the reason', async () => {
		const result = await correlateCertificates(
			'shop.example.com',
			['b.example.org'],
			binding({ error: 'invalid_request: window must be at most 86400 seconds' }, 400),
			undefined,
			{
				windowSeconds: 90_000,
			},
		);
		expect(result.status).toBe('unavailable');
		expect(result.reason).toContain('window must be at most 86400 seconds');
	});
});

describe('checkCorrelationRequest', () => {
	it('accepts one to four distinct candidates that are not the subject', () => {
		expect(checkCorrelationRequest('a.example.com', ['b.example.org'])).toBeNull();
		expect(checkCorrelationRequest('a.example.com', ['b.example.org', 'c.example.org', 'd.example.org', 'e.example.org'])).toBeNull();
	});

	it('refuses more than four candidates in plain words', () => {
		const message = checkCorrelationRequest('a.example.com', ['b.org', 'c.org', 'd.org', 'e.org', 'f.org']);
		expect(message).toBe('Invalid candidate_domains: give at most 4 domains to compare against the subject.');
	});

	it('refuses the subject repeated as a candidate, in any letter case', () => {
		expect(checkCorrelationRequest('a.example.com', ['b.example.org', 'A.Example.com'])).toBe(
			'Invalid candidate_domains: the subject domain cannot also be a candidate.',
		);
	});

	it('refuses an empty list and a repeated candidate', () => {
		expect(checkCorrelationRequest('a.example.com', [])).toBe(
			'Invalid candidate_domains: give at least 1 domain to compare against the subject.',
		);
		expect(checkCorrelationRequest('a.example.com', ['b.org', 'B.org'])).toBe(
			'Invalid candidate_domains: each candidate may be listed once.',
		);
	});
});

describe('formatCertificateCorrelation', () => {
	it('says not-assessed never means unrelated and dates the shared-certificate evidence', async () => {
		const { fetch } = binding(indexAnswer(['blog.example.org']));
		const result = await correlateCertificates('shop.example.com', ['blog.example.org'], { fetch }, undefined, {});
		for (const format of ['full', 'compact'] as const) {
			const text = formatCertificateCorrelation(result, format);
			expect(text).toContain('not-assessed never means unrelated');
			expect(text).toContain('7 December 2026');
			expect(text).toContain('blog.example.org');
			expect(text).toContain('observed');
		}
	});

	it('names a failed lookup as such, with every signal not-assessed', async () => {
		const result = await correlateCertificates('shop.example.com', ['b.example.org'], undefined, undefined, {});
		const text = formatCertificateCorrelation(result);
		expect(text).toContain('failed lookup');
		expect(text).toContain('not-assessed');
		expect(text).not.toMatch(/: absent\b/);
	});
});

describe('correlate_certificates as a tool', () => {
	it('is listed, marked paid-only, and keeps its description within the weight limits', () => {
		const tool = handleToolsList().tools.find((t) => t.name === 'correlate_certificates');
		expect(tool).toBeDefined();
		expect(tool!._meta.paidOnly).toBe(true);
		expect(tool!.description.length).toBeLessThanOrEqual(400);
		expect(tool!.description).toContain('not-assessed');
		expect(tool!.description).toContain('7 December 2026');
		expect(Object.keys(tool!.inputSchema.properties as object).sort()).toEqual(['candidate_domains', 'domain', 'format', 'window_seconds']);
	});

	it('returns the three signals for a stubbed index answer', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const { fetch } = binding(indexAnswer(['blog.example.org']));
		const result = await handleToolsCall(
			{ name: 'correlate_certificates', arguments: { domain: 'Shop.Example.com', candidate_domains: ['blog.example.org'] } },
			undefined,
			{ certstream: { fetch } } as never,
		);
		expect(result.isError).not.toBe(true);
		const content = result.structuredContent as { status: string; candidates: Array<Record<string, { status: string }>> };
		expect(content.status).toBe('ok');
		expect(SIGNALS.map((s) => content.candidates[0]![s]!.status)).toEqual(['observed', 'absent', 'not-assessed']);
	});

	it('answers not-assessed, not an error, when no index is bound', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const result = await handleToolsCall({
			name: 'correlate_certificates',
			arguments: { domain: 'shop.example.com', candidate_domains: ['blog.example.org'] },
		});
		expect(result.isError).not.toBe(true);
		const content = result.structuredContent as { status: string; candidates: Array<Record<string, { status: string }>> };
		expect(content.status).toBe('unavailable');
		expect(SIGNALS.map((s) => content.candidates[0]![s]!.status)).toEqual(['not-assessed', 'not-assessed', 'not-assessed']);
	});

	it('refuses five candidates and a repeated subject with a plain message, without calling the index', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const { fetch, spy } = binding(indexAnswer([]));
		const five = await handleToolsCall(
			{
				name: 'correlate_certificates',
				arguments: { domain: 'shop.example.com', candidate_domains: ['a.org', 'b.org', 'c.org', 'd.org', 'e.org'] },
			},
			undefined,
			{ certstream: { fetch } } as never,
		);
		expect(five.isError).toBe(true);
		expect(five.content[0]!.text).toContain('give at most 4 domains');
		const repeated = await handleToolsCall(
			{ name: 'correlate_certificates', arguments: { domain: 'shop.example.com', candidate_domains: ['SHOP.example.com'] } },
			undefined,
			{ certstream: { fetch } } as never,
		);
		expect(repeated.isError).toBe(true);
		expect(repeated.content[0]!.text).toContain('subject domain cannot also be a candidate');
		expect(spy).not.toHaveBeenCalled();
	});
});

describe('what the text claims', () => {
	it('says an absent shared-certificate result covers only certificates logged after 7 December 2026', async () => {
		const body = indexAnswer(['blog.example.org']);
		body.candidates[0]!.sharedCertificate = { status: 'absent', serials: [] } as never;
		const { fetch } = binding(body);
		const result = await correlateCertificates('shop.example.com', ['blog.example.org'], { fetch }, undefined, {});
		expect(result.candidates[0]!.sharedCertificate.status).toBe('absent');
		for (const format of ['full', 'compact'] as const) {
			const text = formatCertificateCorrelation(result, format);
			expect(text).toContain(
				'Shared-certificate evidence exists only for certificates logged after 7 December 2026; an absent covers only those.',
			);
			expect(text).not.toContain('before that, the signal is not-assessed');
		}
		expect(formatCertificateCorrelation(result)).toContain('absent (none found among the rows the index holds)');
	});

	it('carries the certificate span with a sibling link so a bulk certificate is not read as strong', async () => {
		const body = indexAnswer(['blog.example.org']);
		body.candidates[0]!.siblingLink = { status: 'observed', firstSeen: null, notAfter: null, apexCount: 100 } as never;
		const { fetch } = binding(body);
		const result = await correlateCertificates('shop.example.com', ['blog.example.org'], { fetch }, undefined, {});
		expect(result.candidates[0]!.siblingLink.apexCount).toBe(100);
		expect(formatCertificateCorrelation(result)).toContain('sibling link: observed, on a certificate spanning 100 apexes');
		const plain = indexAnswer(['blog.example.org']);
		const again = await correlateCertificates('shop.example.com', ['blog.example.org'], binding(plain), undefined, {});
		expect(formatCertificateCorrelation(again)).not.toContain('spanning');
	});

	it('says once that the index refused a bad request', async () => {
		const result = await correlateCertificates(
			'shop.example.com',
			['b.example.org'],
			binding({ error: 'invalid_request: window must be at most 86400 seconds' }, 400),
			undefined,
			{ windowSeconds: 90_000 },
		);
		const text = formatCertificateCorrelation(result);
		expect(text).toContain('refused the request: invalid_request: window must be at most 86400 seconds');
		expect(text).not.toContain('did not answer');
		expect(text.match(/refused the request/g)).toHaveLength(1);
	});
});

describe('a name with no registrable apex', () => {
	it('is refused as a candidate and as the subject', () => {
		expect(checkCorrelationRequest('example.com', ['co.uk'])).toBe(
			'Invalid candidate_domains: co.uk is a public suffix with no registrable domain of its own; name a domain under it.',
		);
		expect(checkCorrelationRequest('co.uk', ['example.com'])).toBe(
			'Invalid domain: co.uk is a public suffix with no registrable domain of its own; name a domain under it.',
		);
		expect(checkCorrelationRequest('example.com', ['shop.co.uk'])).toBeNull();
	});

	it('is refused by the tool before the index is called', async () => {
		const { handleToolsCall } = await import('../src/handlers/tools');
		const { fetch, spy } = binding(indexAnswer([]));
		for (const args of [
			{ domain: 'example.com', candidate_domains: ['co.uk'] },
			{ domain: 'co.uk', candidate_domains: ['example.com'] },
		]) {
			const result = await handleToolsCall({ name: 'correlate_certificates', arguments: args }, undefined, {
				certstream: { fetch },
			} as never);
			expect(result.isError).toBe(true);
			expect(result.content[0]!.text).toContain('public suffix');
		}
		expect(spy).not.toHaveBeenCalled();
	});
});
