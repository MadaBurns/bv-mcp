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
import { RobotsDisallowedError } from '../../robots-gate';
import { buildCheckResult, computeScanScore, createFinding } from '../../scoring';
import type { CheckResult, FetchFunction } from '../../types';

const HSTS = { 'strict-transport-security': 'max-age=31536000; includeSubDomains' };
const ALL_CLEAR = 'HTTPS and HSTS properly configured';
const CHAIN_UNSEEN = 'HTTPS redirect chain not assessable';
const PLAIN_UNSEEN = 'HTTP to HTTPS redirect not assessed';

const to = (location: string, headers: Record<string, string> = {}) =>
	new Response(null, { status: 301, headers: { location, ...headers } });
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

const UNREAD_STATUSES = [[202], [204], [205], [304], [401], [403], [405], [429], [500], [503]];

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

describe('only 301, 302, 303, 307 and 308 are redirects', () => {
	const answer = (status: number, location: string, headers: Record<string, string> = {}) =>
		new Response(null, { status, headers: { location, ...headers } });

	it.each([[301], [302], [303], [307], [308]])('a later %d to http:// is a drop', async (status) => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => answer(status, 'http://www.sample.net/'),
		});
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual(['HTTPS redirects to HTTP']);
	});

	it('a later 304 with an http:// Location is an end that was not seen', async () => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => answer(304, 'http://www.sample.net/'),
		});
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([CHAIN_UNSEEN]);
		expect(result.score).toBe(100);
	});

	it('a first 304 with an http:// Location is not scored', async () => {
		const { fetchFn } = site({ 'https://sample.net': () => answer(304, 'http://sample.net/') });
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual(['HTTPS response carried no content']);
		expect(result.checkStatus).toBe('error');
	});

	it.each([[300], [305]])('a %d is a page, so its Location is neither followed nor a drop', async (status) => {
		const { asked, fetchFn } = site({ 'https://sample.net': () => answer(status, 'http://sample.net/', HSTS) });
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual([ALL_CLEAR]);
		expect(asked).toEqual(['https://sample.net', 'http://sample.net']);
	});

	it.each([['http://sample.net/a'], ['https://sample.net/']])('a plain 304 with Location %s is not checked', (location) => {
		expect(getHttpRedirectFindings('sample.net', 304, location).map((finding) => finding.title)).toEqual([PLAIN_UNSEEN]);
	});

	it('a plain 300 with an https:// Location does not redirect', () => {
		expect(getHttpRedirectFindings('sample.net', 300, 'https://sample.net/').map((finding) => finding.title)).toEqual([
			'No HTTP to HTTPS redirect',
		]);
	});
});

describe('the third fetched answer', () => {
	const chain = (last: () => Response) =>
		site({
			'https://sample.net': () => to('https://a.sample.net/', HSTS),
			'https://a.sample.net/': () => to('https://b.sample.net/'),
			'https://b.sample.net/': () => to('https://c.sample.net/'),
			'https://c.sample.net/': last,
		});

	it('counts when it points to http://, without another request', async () => {
		const { asked, fetchFn } = chain(() => to('http://c.sample.net/'));
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual(['HTTPS redirects to HTTP']);
		expect(result.score).toBe(60);
		expect(asked).toEqual(['https://sample.net', 'https://a.sample.net/', 'https://b.sample.net/', 'https://c.sample.net/']);
	});

	it('is an end that was not seen when it points to a fourth encrypted address', async () => {
		const { asked, fetchFn } = chain(() => to('https://d.sample.net/'));
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([CHAIN_UNSEEN]);
		expect(result.findings[0].metadata?.redirectOutcome).toBe('hop_cap');
		expect(asked).not.toContain('https://d.sample.net/');
	});
});

describe('a plain address whose request fails', () => {
	const failing = (error: Error) =>
		site({
			'https://sample.net': () => page(HSTS),
			'http://sample.net': () => {
				throw error;
			},
		}).fetchFn;

	it.each<[string, Error, string]>([
		['is refused', new TypeError('connection refused'), 'transport_error'],
		['times out', new DOMException('too slow', 'TimeoutError'), 'timeout'],
		['is forbidden by robots.txt', new RobotsDisallowedError('http://sample.net'), 'robots_disallowed'],
	])('is reported as not checked when it %s, without a score change', async (_case, error, errorKind) => {
		const result = await checkSSL('sample.net', failing(error));
		expect(titles(result)).toEqual([PLAIN_UNSEEN]);
		expect(result.findings[0]).toMatchObject({ severity: 'info', metadata: { inconclusive: true, errorKind } });
		expect(result.findings[0].detail).toMatch(/^HTTPS was measured\. /);
		expect(result).toMatchObject({ score: 100, verdict: 'not_assessed' });
		expect(result.checkStatus).toBeUndefined();
		// The raw error text comes from outside and is not repeated.
		expect(result.findings[0].detail).not.toContain(error.message);
	});
});

describe('every redirect target is read the same way', () => {
	const DROPS = ['http://sample.net/', 'http://host.sample.net:8080/', 'HTTP://host.sample.net/', 'HTTP://HOST.sample.net:8080/'];

	it.each(DROPS)('a first step to %s is a drop, and it is not contacted', async (target) => {
		const { asked, fetchFn } = site({ 'https://sample.net': () => to(target, HSTS) });
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual(['HTTPS redirects to HTTP']);
		expect(result.score).toBe(60);
		expect(asked).toEqual(['https://sample.net']);
	});

	it.each(DROPS)('a later step to %s is the same drop with the same score', async (target) => {
		const { asked, fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => to(target),
		});
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual(['HTTPS redirects to HTTP']);
		expect(result.score).toBe(60);
		expect(asked).toEqual(['https://sample.net', 'https://www.sample.net/']);
	});

	it.each<[string, Record<string, () => Response>]>([
		['first', { 'https://sample.net': () => to('https://sample.net:8443/', HSTS) }],
		[
			'later',
			{
				'https://sample.net': () => to('https://www.sample.net/', HSTS),
				'https://www.sample.net/': () => to('HTTPS://www.sample.net:8443/'),
			},
		],
	])('a %s step to an encrypted address on another port is an end that was not seen', async (_step, answers) => {
		const { asked, fetchFn } = site(answers);
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([CHAIN_UNSEEN]);
		expect(result.findings[0].metadata?.redirectOutcome).toBe('nonstandard_port');
		expect(result.score).toBe(100);
		expect(asked.filter((url) => url.includes('8443'))).toEqual([]);
	});

	it.each([
		['https://www.sample.net:443/', ALL_CLEAR],
		['http://www.sample.net:80/', 'HTTPS redirects to HTTP'],
	])('a later step to %s is read as the standard port', async (target, title) => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://shop.sample.net/', HSTS),
			'https://shop.sample.net/': () => to(target),
			'https://www.sample.net/': () => page(),
		});
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual([title]);
	});

	it('a relative target stays on the address that gave it', async () => {
		const { asked, fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', HSTS),
			'https://www.sample.net/': () => to('/en'),
			'https://www.sample.net/en': () => page(),
		});
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual([ALL_CLEAR]);
		expect(asked).toContain('https://www.sample.net/en');
	});

	it('a plain address that redirects to HTTPS in capitals is a good redirect', async () => {
		const { fetchFn } = site({ 'https://sample.net': () => page(HSTS), 'http://sample.net': () => to('HTTPS://sample.net/') });
		expect(titles(await checkSSL('sample.net', fetchFn))).toEqual([ALL_CLEAR]);
	});
});

describe('a 405 to HEAD at the end of an encrypted redirect', () => {
	it.each<[string, Record<string, string>, object]>([
		['keeps the score when HSTS was read', HSTS, { score: 100, verdict: 'not_assessed' }],
		['excludes the category when it was not', {}, { score: 0, checkStatus: 'error' }],
	])('%s', async (_case, headers, expected) => {
		const { fetchFn } = site({
			'https://sample.net': () => to('https://www.sample.net/', headers),
			'https://www.sample.net/': () => new Response(null, { status: 405 }),
		});
		const result = await checkSSL('sample.net', fetchFn);
		expect(titles(result)).toEqual([CHAIN_UNSEEN]);
		expect(result).toMatchObject(expected);
	});
});

it('the drop finding names the risk only for software that follows the address as written', async () => {
	const { fetchFn } = site({ 'https://sample.net': () => to('http://sample.net/', HSTS) });
	const [finding] = (await checkSSL('sample.net', fetchFn)).findings;
	expect(finding.detail).toBe(
		'sample.net redirects HTTPS requests to HTTP. A visitor whose software follows that address as written is not protected by encryption.',
	);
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
