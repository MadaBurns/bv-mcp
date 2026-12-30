// SPDX-License-Identifier: BUSL-1.1

import { afterEach, describe, expect, it, vi } from 'vitest';
import { spfAllowsAnySender } from '@blackveil/dns-checks/scoring';
import { buildCheckResult, computeScanScore, createFinding, type CheckResult } from '../src/lib/scoring';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();

afterEach(() => restore());

/** TXT answers by name. `'SERVFAIL'` makes the resolver fail for that name. */
function mockTxt(zone: Record<string, string[] | 'SERVFAIL'>) {
	globalThis.fetch = vi.fn().mockImplementation(async (url: string | URL) => {
		const name = new URL(url.toString()).searchParams.get('name') ?? '';
		const entry = zone[name] ?? [];
		if (entry === 'SERVFAIL') {
			return new Response(JSON.stringify({ Status: 2, Question: [{ name, type: 16 }] }), {
				headers: { 'content-type': 'application/dns-json' },
			});
		}
		return createDohResponse(
			[{ name, type: 16 }],
			entry.map((data) => ({ name, type: 16, TTL: 300, data: `"${data}"` })),
		);
	});
}

const DMARC = { '_dmarc.example.com': ['v=DMARC1; p=reject'] };

const CASES: { label: string; zone: Record<string, string[] | 'SERVFAIL'>; titles: string[] }[] = [
	{
		label: 'a redirect chain ending in a neutral rule',
		zone: { 'example.com': ['v=spf1 redirect=a.t.com'], 'a.t.com': ['v=spf1 redirect=b.t.com'], 'b.t.com': ['v=spf1 ?all'] },
		titles: ['SPF redirect target allows any sender: ?all'],
	},
	{
		label: 'syntax errors',
		zone: { 'example.com': ['v=spf1 inlcude:_spf.google.com ip4:1.2.3 ip4:10.0.0.1/99 -all'] },
		titles: ['SPF syntax error'],
	},
	{
		label: 'an include with no SPF record',
		zone: { 'example.com': ['v=spf1 include:empty.t.com -all'] },
		titles: ['SPF include points to a name without SPF'],
	},
];

const isDefect = (f: CheckResult['findings'][number]) => f.metadata?.spfDefect === true;

/** The same result as it read before these findings existed: they are gone and the clean status is back. */
function withoutDefects(result: CheckResult): CheckResult {
	const kept = result.findings.filter((f) => !isDefect(f));
	const findings = result.findings.some((f) => f.metadata?.spfRecordOtherwiseClean)
		? [...kept, createFinding('spf', 'SPF record configured', 'info', 'SPF record found and properly configured')]
		: kept;
	return buildCheckResult('spf', findings);
}

describe('check_spf records that do not work as published', () => {
	it.each(CASES)('names $label and moves no verdict', async ({ zone, titles }) => {
		mockTxt({ ...DMARC, ...zone });
		const { checkSpf } = await import('../src/tools/check-spf');
		const { computeMaturityStage } = await import('../src/tools/scan/maturity-staging');
		const { classifyControlSatisfaction } = await import('../src/lib/control-presence');
		const { isCategoryNonApplicable } = await import('../src/tools/scan/format-report');
		const result = await checkSpf('example.com');

		const defects = result.findings.filter(isDefect);
		expect(defects.map((f) => f.title)).toEqual(titles);
		expect(defects[0].severity).toBe('low');
		expect(defects[0].metadata).toMatchObject({ missingControl: false, penaltyOverride: 0 });
		expect(defects[0].title).not.toMatch(/No SPF record/i);
		expect(result.findings.some((f) => f.title === 'SPF record configured')).toBe(false);

		const before = withoutDefects(result);
		expect(result.score).toBe(before.score);
		expect(result.passed).toBe(before.passed);
		expect(computeScanScore([result]).overall).toBe(computeScanScore([before]).overall);
		expect(computeMaturityStage([result]).stage).toBe(computeMaturityStage([before]).stage);
		expect(classifyControlSatisfaction(result)).toBe(classifyControlSatisfaction(before));
		for (const profile of ['mail_enabled', 'non_mail', 'web_only']) {
			expect(isCategoryNonApplicable(result, 'spf', profile, 100)).toBe(isCategoryNonApplicable(before, 'spf', profile, 100));
		}
	});

	it('says in the detail, under the same title, that an include target could not be read', async () => {
		mockTxt({ ...DMARC, 'example.com': ['v=spf1 include:broken.t.com -all'], 'broken.t.com': 'SERVFAIL' });
		const { checkSpf } = await import('../src/tools/check-spf');
		const result = await checkSpf('example.com');
		expect(result.findings.map((f) => f.title)).toEqual(['SPF record configured']);
		expect(result.findings[0].severity).toBe('info');
		expect(result.findings[0].detail).toContain('did not complete for broken.t.com');
		expect(result.findings[0].detail).not.toContain('properly configured');
		expect(result.score).toBe(100);
	});

	it.each([
		['an include', 'v=spf1 include:_spf.t.com -all'],
		['a redirect', 'v=spf1 redirect=_spf.t.com'],
	])('treats %s to +all like a direct +all in the score, maturity stage and spoofability', async (_label, record) => {
		const { checkSpf } = await import('../src/tools/check-spf');
		const { computeMaturityStage } = await import('../src/tools/scan/maturity-staging');
		const { assessSpoofability } = await import('../src/tools/assess-spoofability');
		const read = async (own: string) => {
			mockTxt({ ...DMARC, 'example.com': [own], '_spf.t.com': ['v=spf1 +all'] });
			const result = await checkSpf('example.com');
			return {
				score: result.score,
				passed: result.passed,
				critical: result.findings.filter((f) => f.severity === 'critical').map((f) => f.title),
				stage: computeMaturityStage([result]).stage,
				spoofability: await assessSpoofability('example.com'),
			};
		};
		const direct = await read('v=spf1 +all');
		const through = await read(record);
		expect(direct.critical).toEqual(['Permissive SPF: +all']);
		expect(direct.spoofability.spfProtection).toBe(0);
		expect({ ...through, spoofability: through.spoofability.spfProtection }).toEqual({
			...direct,
			spoofability: direct.spoofability.spfProtection,
		});
	});

	it('accepts valid terms, macros and unknown modifiers', async () => {
		mockTxt({
			...DMARC,
			'example.com': [
				'v=spf1 a a:t.com/24 mx//64 a/24//64 ip4:192.0.2.0/24 ip6:2001:db8::/32 ip6:::ffff:192.0.2.1 exists:%{i}._spf.t.com ptr ra=t.com -all',
			],
		});
		const { checkSpf } = await import('../src/tools/check-spf');
		const result = await checkSpf('example.com');
		expect(result.findings.filter(isDefect)).toEqual([]);
	});

	it('does not follow a redirect that an all mechanism overrides', async () => {
		mockTxt({ ...DMARC, 'example.com': ['v=spf1 -all redirect=_spf.t.com'], '_spf.t.com': ['v=spf1 +all'] });
		const { checkSpf } = await import('../src/tools/check-spf');
		const result = await checkSpf('example.com');
		expect(result.findings.filter(isDefect)).toEqual([]);
	});
});

describe('resolve_spf_chain record problems', () => {
	async function issues(zone: Record<string, string[] | 'SERVFAIL'>) {
		mockTxt(zone);
		const { resolveSpfChain } = await import('../src/tools/resolve-spf-chain');
		return (await resolveSpfChain('example.com')).issues;
	}
	const types = async (zone: Record<string, string[]>) => (await issues(zone)).map((i) => i.type);

	it('reports a domain with no SPF record as missing, not as a wasted include', async () => {
		expect(await types({})).toEqual(['missing_record']);
	});

	it('reports duplicate records', async () => {
		expect(await types({ 'example.com': ['v=spf1 -all', 'v=spf1 ~all'] })).toEqual(['duplicate_record']);
	});

	const OPEN: [string, Record<string, string[] | 'SERVFAIL'>, string][] = [
		['an include', { 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 +all'] }, 'open_include'],
		['a redirect', { 'example.com': ['v=spf1 redirect=a.t.com'], 'a.t.com': ['v=spf1 all'] }, 'open_redirect'],
		[
			'an include two levels down',
			{ 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 include:b.t.com -all'], 'b.t.com': ['v=spf1 +all'] },
			'open_include',
		],
		[
			'a redirect two levels down',
			{ 'example.com': ['v=spf1 redirect=a.t.com'], 'a.t.com': ['v=spf1 redirect=b.t.com'], 'b.t.com': ['v=spf1 +all'] },
			'open_redirect',
		],
		[
			'a redirect inside an include',
			{ 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 redirect=b.t.com'], 'b.t.com': ['v=spf1 +all'] },
			'open_include',
		],
		[
			'an include written after a redirect that uses up the lookups',
			{
				'example.com': ['v=spf1 redirect=b.t.com include:a.t.com'],
				'b.t.com': [`v=spf1 ${'a '.repeat(10)}-all`],
				'a.t.com': ['v=spf1 +all'],
			},
			'open_include',
		],
	];
	const CLOSED: [string, Record<string, string[] | 'SERVFAIL'>][] = [
		['a normal include', { 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 ip4:192.0.2.1 -all'] }],
		['an include with a minus', { 'example.com': ['v=spf1 -include:a.t.com -all'], 'a.t.com': ['v=spf1 +all'] }],
		['an include of a neutral rule', { 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 ?all'] }],
		['a redirect to a neutral rule', { 'example.com': ['v=spf1 redirect=a.t.com'], 'a.t.com': ['v=spf1 ?all'] }],
		['a redirect beside an all', { 'example.com': ['v=spf1 redirect=a.t.com -all'], 'a.t.com': ['v=spf1 +all'] }],
		['an unanswered include', { 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': 'SERVFAIL' }],
		['two records at the included name', { 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 +all', 'v=spf1 -all'] }],
		['two records on the domain', { 'example.com': ['v=spf1 include:a.t.com -all', 'v=spf1 -all'], 'a.t.com': ['v=spf1 +all'] }],
		[
			'an include after one with no SPF, both written after a redirect that uses up the lookups',
			{
				'example.com': ['v=spf1 redirect=b.t.com include:none.t.com include:a.t.com'],
				'b.t.com': [`v=spf1 ${'a '.repeat(8)}include:a.t.com`],
				'a.t.com': ['v=spf1 +all'],
			},
		],
		['a loop before the open include', { 'example.com': ['v=spf1 include:example.com include:a.t.com -all'], 'a.t.com': ['v=spf1 +all'] }],
	];
	const checkSpfSaysOpen = async (zone: Record<string, string[] | 'SERVFAIL'>) => {
		mockTxt({ ...DMARC, ...zone });
		const { checkSpf } = await import('../src/tools/check-spf');
		return spfAllowsAnySender(await checkSpf('example.com'));
	};

	it.each(OPEN)('reports %s to +all once, as critical, as check_spf does', async (_label, zone, type) => {
		const found = await issues(zone);
		const open = found.filter((i) => i.type.startsWith('open_'));
		expect(open.map((i) => [i.type, i.severity])).toEqual([[type, 'critical']]);
		const openName = Object.keys(zone).find((name) => /^v=spf1 \+?all$/.test(zone[name][0]))!;
		expect(open[0].detail).toContain(openName);
		expect(await checkSpfSaysOpen(zone)).toBe(true);
	});

	it('names the address range, not +all, when an included range lets anyone send', async () => {
		const zone = { 'example.com': ['v=spf1 include:a.t.com -all'], 'a.t.com': ['v=spf1 ip4:0.0.0.0/0 -all'] };
		const open = (await issues(zone)).filter((i) => i.type.startsWith('open_'));
		expect(open.map((i) => [i.type, i.severity])).toEqual([['open_include', 'critical']]);
		expect(open[0].detail).toContain('every IPv4 address');
		expect(open[0].detail).not.toContain('+all');
		expect(await checkSpfSaysOpen(zone)).toBe(true);
	});

	it.each(CLOSED)('reports no open record for %s, as check_spf does', async (_label, zone) => {
		expect((await issues(zone)).filter((i) => i.type.startsWith('open_') && i.severity === 'critical')).toEqual([]);
		expect(await checkSpfSaysOpen(zone)).toBe(false);
	});

	it('keeps the low issue for a redirect to a neutral rule', async () => {
		const found = await issues({ 'example.com': ['v=spf1 redirect=a.t.com'], 'a.t.com': ['v=spf1 ?all'] });
		expect(found.map((i) => [i.type, i.severity])).toEqual([['open_redirect', 'low']]);
	});
});
