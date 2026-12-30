// SPDX-License-Identifier: BUSL-1.1

/** A step down to plain HTTP, found by the real check, around a scan that does not see where the redirect ends. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { handleToolsCall } from '../src/handlers/tools';
import { buildStructuredScanResult, scanDomain, type ScanDomainResult } from '../src/tools/scan-domain';
import { compareBaseline } from '../src/tools/compare-baseline';
import { validateFix } from '../src/tools/validate-fix';
import { comparableFindings, type StoredScan } from '../src/tenants/alerts/unmeasured';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import type { DriftReport } from '../src/tools/analyze-drift';
import { createDohResponse, httpResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
const TYPES: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16 };
const HSTS = 'max-age=31536000; includeSubDomains';
const DROP = 'HTTPS redirects to HTTP';
const UNSEEN = 'HTTPS redirect chain not assessable';
const PLAIN_UNSEEN = 'HTTP to HTTPS redirect not assessed';
const NO_REDIRECT = 'No HTTP to HTTPS redirect';

beforeEach(() => {
	IN_MEMORY_CACHE.clear();
	// Every lookup opens a deadline that stays until it passes, and the runtime allows 10,000 at a time. The answers here come at once.
	vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal);
});
afterEach(() => {
	vi.restoreAllMocks();
	restore();
});

type Answer = () => Response;
const to = (location: string, hsts?: string) => () =>
	new Response(null, { status: 301, headers: { location, ...(hsts ? { 'strict-transport-security': hsts } : {}) } });
const page = (hsts?: string) => () => new Response('OK', { status: 200, headers: hsts ? { 'strict-transport-security': hsts } : {} });
const status = (code: number) => () => new Response(null, { status: code });
const timeout: Answer = () => {
	throw new DOMException('too slow', 'TimeoutError');
};

interface Site {
	/** The first encrypted answer. */
	first?: Answer;
	/** What `https://www.example.com/` answers. */
	www?: Answer;
	/** What `http://example.com` answers. */
	plain?: Answer;
	/** The domain's SPF record. */
	spf?: string;
}
const WWW = 'https://www.example.com/';

function mockSite({
	first = to(WWW, HSTS),
	www = page(HSTS),
	plain = to('https://example.com/'),
	spf = 'v=spf1 ip4:192.0.2.0/24 -all',
}: Site) {
	const zone: Record<string, string[]> = {
		'example.com TXT': [`"${spf}"`],
		'example.com NS': ['ns1.example.com.', 'ns2.example.com.'],
		'example.com MX': ['10 mail.example.com.'],
		'example.com A': ['192.0.2.1'],
	};
	const answers: Record<string, Answer> = { 'https://example.com/': first, [WWW]: www, 'http://example.com/': plain };
	globalThis.fetch = vi.fn().mockImplementation(async (input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name')?.replace(/\.$/, '');
		if (!name) return url.pathname === '/robots.txt' ? httpResponse('', 404) : (answers[url.href]?.() ?? httpResponse('OK'));
		const asked = url.searchParams.get('type') ?? 'A';
		const label = Object.keys(TYPES).find((key) => key === asked || String(TYPES[key]) === asked) ?? asked;
		const type = TYPES[label] ?? Number(asked);
		return createDohResponse(
			[{ name, type }],
			(zone[`${name} ${label}`] ?? []).map((data) => ({ name, type, TTL: 300, data })),
		);
	});
}

const scan = (site: Site): Promise<ScanDomainResult> => {
	mockSite(site);
	return scanDomain('example.com', undefined, { forceRefresh: true });
};
const ssl = (result: ScanDomainResult) => result.checks.find((check) => check.category === 'ssl');
const sslTitles = (result: ScanDomainResult) => ssl(result)?.findings.map((finding) => finding.title);

const drift = async (before: Site, after: Site) => {
	const baseline = JSON.stringify(buildStructuredScanResult(await scan(before)));
	mockSite(after);
	const result = await handleToolsCall({ name: 'analyze_drift', arguments: { domain: 'example.com', baseline, force_refresh: true } });
	const report = result.structuredContent as unknown as DriftReport;
	return { report, fixed: report.improvements.map((f) => f.title), text: result.content.map((part) => part.text).join('\n') };
};

/** The policy verdict on the website check alone: the scans here leave other checks unmeasured. */
const policy = async (site: Site) => {
	const result = await scan(site);
	return compareBaseline({ ...result, checks: result.checks.filter(({ category }) => category === 'ssl') }, { max_critical_findings: 0 });
};

const stored = async (site: Site): Promise<StoredScan> => {
	const snapshot = toTenantScanSnapshot(await scan(site));
	return {
		unmeasured: new Set(snapshot.unmeasured),
		findings: snapshot.findings.map(({ category, title, severity }) => ({ domain: 'example.com', category, title, severity })),
	};
};
/** The `ssl` rows that the weekly alert would call gained and lost. Earlier scans are given newest first. */
const weekly = async (now: Site, ...before: Site[]) => {
	const current = await stored(now);
	const earlier: StoredScan[] = [];
	for (const site of before) earlier.push(await stored(site));
	const compared = comparableFindings(current, earlier);
	const rows = (list: typeof compared.current) => list.filter((row) => row.category === 'ssl').map((row) => `${row.severity} ${row.title}`);
	const [after, known] = [rows(compared.current), rows(compared.baseline)];
	return { gained: after.filter((row) => !known.includes(row)), lost: known.filter((row) => !after.includes(row)) };
};
const NOTHING = { gained: [], lost: [] };

const DROPPED: [string, Site][] = [
	['at the first step', { first: to('http://example.com/', HSTS) }],
	['at a later step', { www: to('http://www.example.com/') }],
];
const ENDS: [string, Answer][] = [
	['a loop', to(WWW)],
	['a 503', status(503)],
	['a timeout', timeout],
];
const CASES = DROPPED.flatMap(([where, before]) => ENDS.map(([what, www]) => [where, what, before, { www }] as const));

describe.each(CASES)('a step down to HTTP %s, and then %s', (_where, _what, before, after) => {
	it('is found by the first scan, and the second one says that it did not see the end', async () => {
		const [first, second] = [await scan(before), await scan(after)];
		expect(sslTitles(first)).toEqual([DROP]);
		expect(ssl(first)?.score).toBe(60);
		expect(sslTitles(second)).toEqual([UNSEEN]);
	});

	it('is not fixed in drift, and the score is not better', async () => {
		const { report, fixed, text } = await drift(before, after);
		expect(fixed).toEqual([]);
		expect(report.categoryDeltas).not.toHaveProperty('ssl');
		expect(report.scoreDelta).toBeNull();
		expect(report.classification).toBe('inconclusive');
		expect(report.redirectEndUnseen).toBe(true);
		expect(text).toContain('could not see where the HTTPS redirect ends, so no website problem is counted as fixed');
	});

	it('does not turn a failed policy baseline into a passed one', async () => {
		expect((await policy(before)).passed).toBe(false);
		expect(await policy(after)).toMatchObject({
			passed: null,
			inconclusiveRules: ['max_critical_findings'],
		});
	});

	it('is neither lost nor new in the weekly comparison', async () => {
		expect((await stored(after)).unmeasured).toContain('ssl');
		expect(await weekly(after, before)).toEqual(NOTHING);
		expect(await weekly(before, after, before)).toEqual(NOTHING);
		expect(await weekly(after, after, before)).toEqual(NOTHING);
	});

	it('is not fixed for validate_fix', async () => {
		mockSite(after);
		expect((await validateFix('example.com', 'ssl')).verdict).toBe('partial');
	});
});

describe.each(DROPPED)('a step down to HTTP %s that is really gone', (_where, before) => {
	const after: Site = { www: page(HSTS) };

	it('is fixed in drift, with its points', async () => {
		const { report, fixed } = await drift(before, after);
		expect(fixed).toEqual([DROP]);
		expect(report.categoryDeltas.ssl).toEqual({ from: 60, to: 100, delta: 40 });
		expect(report.scoreDelta).toBeGreaterThan(0);
		expect(report.classification).toBe('improving');
		expect(report).not.toHaveProperty('redirectEndUnseen');
	});

	it('is fixed for the baseline, the weekly comparison and validate_fix', async () => {
		expect((await policy(after)).passed).toBe(true);
		expect((await weekly(after, before)).lost).toEqual([`critical ${DROP}`]);
		// Also when a week in between did not see the end.
		expect((await weekly(after, { www: status(503) }, before)).lost).toEqual([`critical ${DROP}`]);
		mockSite(after);
		expect((await validateFix('example.com', 'ssl')).verdict).toBe('fixed');
	});
});

describe('other changes around a redirect whose end was not seen', () => {
	const unseen: Site = { www: status(503) };

	it('calls no other website finding fixed', async () => {
		const short = to(WWW, 'max-age=3600; includeSubDomains');
		expect((await drift({ first: short }, unseen)).fixed).toEqual([]);
		expect(await weekly(unseen, { first: short })).toEqual(NOTHING);
	});

	it('does not call the score better when the check is left out for want of HSTS', async () => {
		const { report } = await drift({ first: to(WWW), www: to('http://www.example.com/') }, { first: to(WWW), www: status(503) });
		expect(report.improvements).toEqual([]);
		expect(report.scoreDelta).toBeNull();
		expect(report.classification).toBe('inconclusive');
	});

	it('does not count the points of a website check that only the new scan could score', async () => {
		const { report } = await drift({ first: to(WWW), www: status(503) }, { first: to(WWW) });
		expect(report.scoreDelta === null || report.scoreDelta <= 0).toBe(true);
		expect(report.classification).toBe('stable');
	});

	it('still reports a new step down, a new website fault and a fix in another check', async () => {
		const down: Site = { www: to('http://www.example.com/') };
		expect((await drift(unseen, down)).report.regressions.map((f) => f.title)).toEqual([DROP]);
		expect((await weekly(down, unseen, {})).gained).toEqual([`critical ${DROP}`]);
		// No earlier scan saw the end, so the problem is sent in the first week that shows it.
		expect((await weekly(down, unseen, unseen)).gained).toEqual([`critical ${DROP}`]);
		const short: Site = { ...unseen, first: to(WWW, 'max-age=3600; includeSubDomains') };
		expect((await drift({}, short)).report.regressions.map((f) => f.title)).toEqual(['HSTS max-age too short']);
		expect((await weekly(short, {})).gained).toEqual(['low HSTS max-age too short']);
		const spf = await drift({ ...down, spf: 'v=spf1 +all' }, unseen);
		expect(spf.fixed).toContain('Permissive SPF: +all');
		expect(spf.fixed).not.toContain(DROP);
		expect(spf.report.scoreDelta).toBeNull();
	});

	it('compares as usual when the end is hidden every time and nothing changed', async () => {
		const { report } = await drift(unseen, unseen);
		expect(report).toMatchObject({ classification: 'stable', scoreDelta: 0 });
		expect(report).not.toHaveProperty('redirectEndUnseen');
		expect(await weekly(unseen, unseen)).toEqual(NOTHING);
		expect(await weekly({}, unseen, {})).toEqual(NOTHING);
	});
});

describe('a missing redirect from the plain address, and then no answer there', () => {
	const missing: Site = { plain: page() };
	const silent: Site = { plain: status(403) };

	it('is not fixed in any comparison', async () => {
		expect(sslTitles(await scan(missing))).toEqual([NO_REDIRECT]);
		expect(sslTitles(await scan(silent))).toEqual([PLAIN_UNSEEN]);
		const { report, fixed } = await drift(missing, silent);
		expect(fixed).toEqual([]);
		expect(report.categoryDeltas).not.toHaveProperty('ssl');
		expect(report.scoreDelta).toBeNull();
		expect(await weekly(silent, missing)).toEqual(NOTHING);
		expect(await weekly(silent, {})).toEqual(NOTHING);
		expect(await weekly(missing, silent, missing)).toEqual(NOTHING);
		mockSite(silent);
		expect((await validateFix('example.com', 'ssl')).verdict).toBe('partial');
	});

	it('is fixed once the plain address redirects, and other website changes are still reported', async () => {
		expect((await drift(missing, {})).fixed).toEqual([NO_REDIRECT]);
		expect((await weekly({}, silent, missing)).lost).toEqual([`medium ${NO_REDIRECT}`]);
		expect((await weekly(missing, silent)).gained).toEqual([`medium ${NO_REDIRECT}`]);
		const down: Site = { ...silent, first: to('http://example.com/', HSTS) };
		expect((await drift(down, silent)).fixed).toEqual([DROP]);
		expect((await weekly(silent, down)).lost).toEqual([`critical ${DROP}`]);
	});
});
