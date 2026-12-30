// SPDX-License-Identifier: BUSL-1.1

/**
 * The website check must say what it did not see.
 *
 * 1. A redirect to another encrypted address is followed to its end also when the first answer
 *    carries HSTS, so a later step down to http:// is reported.
 * 2. A plain http:// address that answers without a page and without a redirect gives a finding
 *    marked as not checked, instead of nothing.
 *
 * Imports the SOURCE modules, not the built `@blackveil/dns-checks`.
 */

import { describe, expect, it } from 'vitest';
import { checkSSL } from '../../checks/check-ssl';
import { getHttpRedirectFindings } from '../../checks/ssl-analysis';
import { buildCheckResult, computeScanScore, createFinding } from '../../scoring';
import type { CheckResult, FetchFunction } from '../../types';

const HSTS = { 'strict-transport-security': 'max-age=31536000; includeSubDomains' };
const ALL_CLEAR = 'HTTPS and HSTS properly configured';
const CHAIN_UNSEEN = 'HTTPS redirect chain not assessable';
const PLAIN_UNSEEN = 'HTTP to HTTPS redirect not assessed';

const to = (location: string, headers: Record<string, string> = {}) => new Response(null, { status: 301, headers: { location, ...headers } });
const page = (headers: Record<string, string> = {}) => new Response(null, { status: 200, headers });
const titles = (result: CheckResult) => result.findings.map((finding) => finding.title);

/** Answers by address. The plain address redirects correctly unless a test says otherwise. */
function site(answers: Record<string, () => Response>) {
	const asked: string[] = [];
	const fetchFn: FetchFunction = async (url) => {
		asked.push(url);
		const answer = { 'http://sample.net': () => to('https://sample.net/'), ...answers }[url];
		if (!answer) throw new TypeError(`no answer for ${url}`);
		return answer();
	};
	return { asked, fetchFn };
}

describe('checkSSL follows an encrypted redirect whose first answer carries HSTS', () => {
	it('reports a drop to http:// at the second step', async () => {
		const { asked, fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => to('http://www.sample.net/'),
		});
		const result = await checkSSL('sample.net', fetchFn);
		expect(asked).toContain('https://www.sample.net/');
		// The first answer's HSTS was read, so its absence must not be claimed.
		expect(titles(result)).toEqual(['HTTPS redirects to HTTP']);
		expect(result).toMatchObject({ score: 60, verdict: 'findings' });
		expect(result.checkStatus).toBeUndefined();
	});

	it('reports a drop to http:// at the third step', async () => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => to('https://shop.sample.net/', HSTS),
			'https://shop.sample.net/': () => to('http://shop.sample.net/', HSTS),
		});
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual(['HTTPS redirects to HTTP']);
	});

	it('stays clean when the redirect ends on an encrypted page, also one without HSTS', async () => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => page(),
		});
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([ALL_CLEAR]);
		expect(result).toMatchObject({ score: 100, verdict: 'clean' });
	});

	it('keeps the findings about the first answer’s HSTS', async () => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', { 'strict-transport-security': 'max-age=3600; includeSubDomains' }),
			'https://www.sample.net/': () => page(HSTS),
		});
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual(['HSTS max-age too short']);
	});

	it.each<[string, () => Response]>([
		['refuses the scanner', () => new Response(null, { status: 403 })],
		['answers without a page', () => new Response(null, { status: 204 })],
		['never settles', () => to('https://www.sample.net/')],
		[
			'cannot be reached',
			() => {
				throw new TypeError('connection refused');
			},
		],
	])('says the end was not seen when the second address %s, and keeps the measured score', async (_case, answer) => {
		const { asked, fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': answer,
		});
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([CHAIN_UNSEEN]);
		expect(result.findings[0]).toMatchObject({
			severity: 'info',
			metadata: { inconclusive: true, errorKind: 'redirect_chain_unresolved' },
		});
		// HSTS was measured, so the category keeps its score. It is not an all-clear.
		expect(result).toMatchObject({ score: 100, verdict: 'not_assessed' });
		expect(result.checkStatus).toBeUndefined();
		// The plain address is still asked.
		expect(asked).toContain('http://sample.net');
	});

	it('does not keep a result whose redirect was cut short by a failed request', async () => {
		const { fetchFn } = site({ 'https://sample.net': () => to('https://www.sample.net/', HSTS) });
		expect((await checkSSL('sample.net', fetchFn)).partial).toBe(true);
	});
});

const UNREAD_STATUSES = [[202], [204], [205], [401], [403], [429], [500], [503]];

describe('a plain address that shows no page and no redirect', () => {
	it.each(UNREAD_STATUSES)('status %d is reported as not checked', async (status) => {
		expect(getHttpRedirectFindings('sample.net', status, null)).toMatchObject([
			{ title: PLAIN_UNSEEN, severity: 'info', metadata: { inconclusive: true, status } },
		]);

		const { fetchFn } = site({ 'https://sample.net': () => page(HSTS), 'http://sample.net': () => new Response(null, { status }) });
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([PLAIN_UNSEEN]);
		expect(result).toMatchObject({ score: 100, verdict: 'not_assessed' });
		expect(result.checkStatus).toBeUndefined();
		expect(result.findings[0].metadata).not.toHaveProperty('missingControl');
	});

	it('status 200 is still a missing redirect', async () => {
		const { fetchFn } = site({ 'https://sample.net': () => page(HSTS), 'http://sample.net': () => page() });
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual(['No HTTP to HTTPS redirect']);
		expect(result.score).toBe(85);
	});
});

describe('the effect on the overall score', () => {
	/** A mail domain with every other core check clean, so only the website check moves the total. */
	const overall = (ssl: CheckResult) => {
		const others = (['spf', 'dmarc', 'dkim', 'dnssec', 'http_security', 'caa', 'mx'] as const).map((category) =>
			buildCheckResult(category, [createFinding(category, 'Configured', 'info', 'Fine.')], true),
		);
		return computeScanScore([...others, ssl]).overall;
	};
	const clean = () => buildCheckResult('ssl', [createFinding('ssl', ALL_CLEAR, 'info', 'Fine.')], true);

	it('a drop to http:// behind HSTS lowers it', async () => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => to('http://www.sample.net/'),
		});
		const before = overall(clean());
		const after = overall(await checkSSL('sample.net', fetchFn));
		expect({ before, after }).toEqual({ before: 100, after: 96 });
	});

	it.each(UNREAD_STATUSES)('a plain address that answers %d does not move it', async (status) => {
		const { fetchFn } = site({ 'https://sample.net': () => page(HSTS), 'http://sample.net': () => new Response(null, { status }) });
		expect(overall(await checkSSL('sample.net', fetchFn))).toBe(overall(clean()));
	});

	it('an encrypted redirect whose end was not seen does not move it', async () => {
		const { fetchFn } = site({ 'https://sample.net': () => to('https://www.sample.net/', HSTS) });
		expect(overall(await checkSSL('sample.net', fetchFn))).toBe(overall(clean()));
	});
});
