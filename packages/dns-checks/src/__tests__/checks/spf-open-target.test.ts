// SPDX-License-Identifier: BUSL-1.1

/**
 * A domain whose included or redirected record lets every server send is as open as one that
 * publishes `+all` itself. SCORE-BEARING. The reading follows RFC 7208: §5.2 for include, §6.1
 * for redirect, §4.6.4 for the lookup limit.
 */

import { describe, it, expect, vi } from 'vitest';
import { checkSPF } from '../../checks/check-spf';
import { findOpenSpfPath, findSpfSyntaxErrors, observeSpfRecord, type SpfTargetObservation } from '../../checks/spf-analysis';
import { spfAllowsAnySender, spfAllQualifier } from '../../scoring';
import type { DNSQueryFunction, Finding } from '../../types';

type Zone = Record<string, string[] | 'FAILS'>;

const HOME = 'example.com';
const BASE: Zone = { [`_dmarc.${HOME}`]: ['v=DMARC1; p=reject'] };

function dns(zone: Zone) {
	const all: Zone = { ...BASE, ...zone };
	return vi.fn(async (name: string, _type: string) => {
		const answer = all[name] ?? [];
		if (answer === 'FAILS') throw new Error('timeout');
		return answer;
	}) satisfies DNSQueryFunction;
}

const check = (zone: Zone) => checkSPF(HOME, dns(zone));
const critical = (findings: Finding[]) => findings.filter((f) => f.severity === 'critical');

const OPEN: [string, Zone, string][] = [
	['an include', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 +all'] }, 'a.example'],
	['an include with an explicit plus', { [HOME]: ['v=spf1 +include:a.example -all'], 'a.example': ['v=spf1 all'] }, 'a.example'],
	['a redirect', { [HOME]: ['v=spf1 redirect=a.example'], 'a.example': ['v=spf1 +all'] }, 'a.example'],
	[
		'an include in an include',
		{ [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 include:b.example -all'], 'b.example': ['v=spf1 +all'] },
		'b.example',
	],
	[
		'a redirect in a redirect',
		{ [HOME]: ['v=spf1 redirect=a.example'], 'a.example': ['v=spf1 redirect=b.example'], 'b.example': ['v=spf1 +all'] },
		'b.example',
	],
	[
		'a redirect in an include',
		{ [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 redirect=b.example'], 'b.example': ['v=spf1 +all'] },
		'b.example',
	],
	[
		'an include in a redirect',
		{ [HOME]: ['v=spf1 redirect=a.example'], 'a.example': ['v=spf1 include:b.example -all'], 'b.example': ['v=spf1 +all'] },
		'b.example',
	],
	['an include before a neutral all', { [HOME]: ['v=spf1 include:a.example ?all'], 'a.example': ['v=spf1 +all'] }, 'a.example'],
	[
		'an include after one that could not be read',
		{ [HOME]: ['v=spf1 include:down.example include:a.example -all'], 'down.example': 'FAILS', 'a.example': ['v=spf1 +all'] },
		'a.example',
	],
	[
		'an include that is the tenth lookup',
		{ [HOME]: [`v=spf1 ${'a '.repeat(9)}include:a.example -all`], 'a.example': ['v=spf1 +all'] },
		'a.example',
	],
	// A redirect is read last, wherever it is written, so the one here is never reached.
	[
		'an include written after a modifier to a name without SPF',
		{ [HOME]: ['v=spf1 redirect=none.example include:a.example'], 'a.example': ['v=spf1 +all'] },
		'a.example',
	],
	[
		'an include whose match comes before the lookup limit is reached',
		{ [HOME]: [`v=spf1 include:a.example ${'a '.repeat(12)}-all`], 'a.example': ['v=spf1 +all'] },
		'a.example',
	],
];

const PROVIDER = ['v=spf1 ip4:192.0.2.0/24 -all'];
const NOT_OPEN: [string, Zone][] = [
	['an include with a normal provider rule', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': PROVIDER }],
	['an include of a soft-fail rule', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 ip4:192.0.2.1 ~all'] }],
	['an include of a neutral rule', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 ?all'] }],
	['an include with a minus', { [HOME]: ['v=spf1 -include:a.example -all'], 'a.example': ['v=spf1 +all'] }],
	['an include with a tilde', { [HOME]: ['v=spf1 ~include:a.example -all'], 'a.example': ['v=spf1 +all'] }],
	['an include with a question mark', { [HOME]: ['v=spf1 ?include:a.example -all'], 'a.example': ['v=spf1 +all'] }],
	[
		'a refusing include that matches everyone first',
		{ [HOME]: ['v=spf1 -include:a.example include:b.example -all'], 'a.example': ['v=spf1 +all'], 'b.example': ['v=spf1 +all'] },
	],
	['a redirect beside an all', { [HOME]: ['v=spf1 redirect=a.example -all'], 'a.example': ['v=spf1 +all'] }],
	[
		'a redirect beside an all in an included rule',
		{ [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 -all redirect=b.example'], 'b.example': ['v=spf1 +all'] },
	],
	['an include after the all', { [HOME]: ['v=spf1 -all include:a.example'], 'a.example': ['v=spf1 +all'] }],
	['a second all in the included rule', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 -all +all'] }],
	['an unanswered include', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': 'FAILS' }],
	['an unanswered redirect', { [HOME]: ['v=spf1 redirect=a.example'], 'a.example': 'FAILS' }],
	[
		'an unanswered lookup one level down',
		{ [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 include:b.example -all'], 'b.example': 'FAILS' },
	],
	[
		'an unanswered refusing include that could match first',
		{ [HOME]: ['v=spf1 -include:down.example include:a.example -all'], 'down.example': 'FAILS', 'a.example': ['v=spf1 +all'] },
	],
	[
		'a refusing include whose own lookup is unanswered one level down',
		{
			[HOME]: ['v=spf1 -include:b.example include:a.example -all'],
			'b.example': ['v=spf1 include:down.example -all'],
			'down.example': 'FAILS',
			'a.example': ['v=spf1 +all'],
		},
	],
	// Each of these is a PermError before anything can pass.
	['an include with no SPF record first', { [HOME]: ['v=spf1 include:none.example include:a.example -all'], 'a.example': ['v=spf1 +all'] }],
	['an included name with two SPF records', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 +all', 'v=spf1 -all'] }],
	['an included rule with a syntax error', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': ['v=spf1 ip4:nonsense +all'] }],
	['two SPF records on the domain', { [HOME]: ['v=spf1 include:a.example -all', 'v=spf1 -all'], 'a.example': ['v=spf1 +all'] }],
	['an include past the lookup limit', { [HOME]: [`v=spf1 ${'a '.repeat(10)}include:a.example -all`], 'a.example': ['v=spf1 +all'] }],
	['a loop before the open include', { [HOME]: [`v=spf1 include:${HOME} include:a.example -all`], 'a.example': ['v=spf1 +all'] }],
	[
		'a redirect written before an include with no SPF record',
		{ [HOME]: ['v=spf1 redirect=a.example include:none.example'], 'a.example': ['v=spf1 +all'] },
	],
	['an included record that starts with a space', { [HOME]: ['v=spf1 include:a.example -all'], 'a.example': [' v=spf1 +all'] }],
	['a macro target', { [HOME]: ['v=spf1 include:%{d}.a.example -all'], '%{d}.a.example': ['v=spf1 +all'] }],
];

describe('checkSPF on a record that is open through an include or redirect', () => {
	it.each(OPEN)('reports %s to +all like a direct +all', async (_label, zone, openName) => {
		const result = await check(zone);
		const direct = await check({ [HOME]: ['v=spf1 +all'] });
		const [finding, ...others] = critical(result.findings);

		expect(others).toEqual([]);
		expect(finding).toMatchObject({ category: 'spf', severity: 'critical', title: critical(direct.findings)[0].title });
		expect(finding.detail).toContain(openName);
		expect(finding.metadata?.allowsAnySender).toBe(true);
		expect(spfAllowsAnySender(result)).toBe(true);
		expect(result.score).toBeLessThanOrEqual(direct.score);
		// The low redirect note would only repeat the critical finding.
		expect(result.findings.filter((f) => f.title.startsWith('SPF redirect target allows'))).toEqual([]);
	});

	it.each(OPEN.filter(([label]) => !label.includes('redirect')))('gives %s the metadata of the direct finding', async (_label, zone) => {
		const [finding] = critical((await check(zone)).findings);
		const own = (zone[HOME] as string[])[0].replace(/ [-?]all$/, ' +all');
		const [direct] = critical((await check({ ...zone, [HOME]: [own] })).findings);
		expect(finding.metadata).toEqual(direct.metadata);
	});

	it('gives a redirect the metadata of the direct finding', async () => {
		const [finding] = critical((await check(OPEN[2][1])).findings);
		const [direct] = critical((await check({ [HOME]: ['v=spf1 redirect=a.example +all'] })).findings);
		expect(finding.metadata).toEqual(direct.metadata);
	});

	it('reports a direct +all once when an include is open as well', async () => {
		const result = await check({ [HOME]: ['v=spf1 include:a.example +all'], 'a.example': ['v=spf1 +all'] });
		expect(critical(result.findings)).toHaveLength(1);
		expect(result.score).toBe(60);
	});

	it.each(NOT_OPEN)('raises no such finding for %s', async (_label, zone) => {
		const result = await check(zone);
		expect(critical(result.findings)).toEqual([]);
		expect(result.findings.filter((f) => f.metadata && 'allowsAnySender' in f.metadata)).toEqual([]);
		expect(spfAllowsAnySender(result)).toBe(false);
	});

	it.each(['v=spf1 +all', 'v=spf1 all'])('marks the direct %s', async (record) => {
		const result = await check({ [HOME]: [record] });
		expect(critical(result.findings).map((f) => f.metadata?.allowsAnySender)).toEqual([true]);
		expect(spfAllowsAnySender(result)).toBe(true);
	});

	it.each<[string, Zone]>([
		['a second SPF record', { [HOME]: ['v=spf1 +all', 'v=spf1 -all'] }],
		['an include with no SPF record', { [HOME]: ['v=spf1 include:none.example +all'] }],
		['a syntax error', { [HOME]: ['v=spf1 ip4:nonsense +all'] }],
		['eleven lookups', { [HOME]: [`v=spf1 ${'a '.repeat(11)}+all`] }],
		['a loop', { [HOME]: [`v=spf1 include:${HOME} +all`] }],
		['a refusing include that matches everyone first', { [HOME]: ['v=spf1 -include:a.example +all'], 'a.example': ['v=spf1 +all'] }],
		['a refusing include that could not be read', { [HOME]: ['v=spf1 -include:a.example +all'], 'a.example': 'FAILS' }],
	])('keeps a direct +all critical but does not mark it beside %s', async (_label, zone) => {
		const result = await check(zone);
		expect(critical(result.findings).map((f) => f.title)).toEqual(['Permissive SPF: +all']);
		expect(spfAllowsAnySender(result)).toBe(false);
	});

	// RFC 7208 §12: a domain ends in a dot and a label that is not all digits, or in a macro, and an address takes no macro.
	it.each([
		'a:192.0.2.1',
		'mx:192.0.2.1/24',
		'a:mailhost',
		'include:mailhost',
		'include:spf.example.com,',
		'ptr:mailhost',
		'ip4:%{i}',
		'bogus:%{i}',
		'a:%{x}.example.com',
		'a:%.example.com',
		'exp=mailhost',
		'ip4:192.0.02.1',
		'ip4:192.0.2.1/024',
		'ip6:2001:db8::/064',
		'a:\u00e9.example.com',
		'custom=\u00e9',
	])('reads %s as a syntax error, so nobody passes', async (term) => {
		expect(findSpfSyntaxErrors(`v=spf1 ${term} -all`)).toEqual([term]);

		const included = await check({ [HOME]: [`v=spf1 ${term} include:a.example -all`], 'a.example': ['v=spf1 +all'] });
		expect(critical(included.findings)).toEqual([]);
		expect(spfAllowsAnySender(included)).toBe(false);

		const direct = await check({ [HOME]: [`v=spf1 ${term} +all`] });
		expect(critical(direct.findings)).toHaveLength(1);
		expect(spfAllowsAnySender(direct)).toBe(false);
	});

	// Only a space separates terms, so any other blank character is part of the term.
	it.each(['\t', '\u00a0', '\u3000', '\ufeff'])('does not read %j as a separator', async (blank) => {
		for (const terms of [`ip4:192.0.2.1${blank}include:a.example`, `custom=a${blank} include:a.example`]) {
			const result = await check({ [HOME]: [`v=spf1 ${terms} -all`], 'a.example': ['v=spf1 +all'] });
			expect(result.findings.map((f) => f.title)).toContain('SPF syntax error');
			expect(critical(result.findings)).toEqual([]);
			expect(spfAllowsAnySender(result)).toBe(false);
		}
	});

	it('accepts several spaces between terms and at the end', () => {
		expect(findSpfSyntaxErrors('v=spf1  mx   -all  ')).toEqual([]);
	});

	it.each([
		'a',
		'a/24//64',
		'mx:mail.example.com/24',
		'a:mail.example.com.',
		'include:_spf.example.xn--p1ai',
		'exists:%{ir}.%{v}._spf.%{d2}',
		'exists:%{l1r-}.%{d}.example.com',
		'include:%{d/}',
		'ptr:example.com',
		'redirect=_spf.%{d}',
		'exp=explain._spf.%{d}',
		'ip4:192.0.2.0/24',
		'ip6:2001:db8::/32',
		'ip4:0.0.0.0/0',
		'ip6:::/0',
		'ip6:2001:0db8::1/128',
		'custom=%{d}',
	])('accepts %s', (term) => {
		expect(findSpfSyntaxErrors(`v=spf1 ${term} -all`)).toEqual([]);
	});

	it('marks a direct +all after ten lookups', async () => {
		expect(spfAllowsAnySender(await check({ [HOME]: [`v=spf1 ${'a '.repeat(10)}+all`] }))).toBe(true);
	});

	it('claims nothing past a name the walk did not reach', () => {
		const observed = new Map<string, SpfTargetObservation>([
			[HOME, observeSpfRecord(['v=spf1 include:skipped.example include:a.example -all'])],
			['a.example', observeSpfRecord(['v=spf1 +all'])],
		]);
		expect(findOpenSpfPath(HOME, observed)).toBeUndefined();
		observed.set('skipped.example', { status: 'unreadable' });
		expect(findOpenSpfPath(HOME, observed)).toEqual([HOME, 'a.example']);
	});

	it.each(['v=spf1 ?all', 'v=spf1 ~all', 'v=spf1 -all', 'v=spf1 ip4:192.0.2.1'])('does not mark %s', async (record) => {
		const result = await check({ [HOME]: [record] });
		expect(result.findings.filter((f) => f.metadata && 'allowsAnySender' in f.metadata)).toEqual([]);
		expect(spfAllowsAnySender(result)).toBe(false);
	});

	it('does not mark a redirect to a neutral rule', async () => {
		const result = await check({ [HOME]: ['v=spf1 redirect=a.example'], 'a.example': ['v=spf1 ?all'] });
		expect(spfAllowsAnySender(result)).toBe(false);
	});

	it('keeps the qualifier signal as the one the domain publishes itself', async () => {
		expect(spfAllQualifier(await check(OPEN[0][1]))).toBe('-all');
		expect(spfAllQualifier(await check(OPEN[2][1]))).toBe('no-all-mechanism');
	});

	it('keeps the low note for a redirect to a neutral rule', async () => {
		const result = await check({ [HOME]: ['v=spf1 redirect=a.example'], 'a.example': ['v=spf1 ?all'] });
		expect(result.findings.map((f) => [f.title, f.severity])).toEqual([['SPF redirect target allows any sender: ?all', 'low']]);
	});

	it('asks each name once', async () => {
		const query = dns(OPEN[3][1]);
		await checkSPF(HOME, query);
		expect(query.mock.calls.map(([name]) => name)).toEqual([HOME, `_dmarc.${HOME}`, 'a.example', 'b.example']);
	});
});
