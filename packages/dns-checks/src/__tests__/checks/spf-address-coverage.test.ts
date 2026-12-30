// SPDX-License-Identifier: BUSL-1.1

/**
 * A record whose address ranges cover every server is as open as `+all`, whatever `all` term ends
 * it. SCORE-BEARING. A receiver connects over IPv4 or IPv6 and a sender picks which, so every
 * address of one family is enough.
 */

import { describe, it, expect, vi } from 'vitest';
import { checkSPF } from '../../checks/check-spf';
import { findOpenSpfPath, observeSpfRecord } from '../../checks/spf-analysis';
import { spfAllowsAnySender } from '../../scoring';
import type { DNSQueryFunction, Finding } from '../../types';

type Zone = Record<string, string[] | 'FAILS'>;

const HOME = 'example.com';
const A = 'a.example';
const B = 'b.example';

/** TXT answers by name, and other types by `TYPE name`. */
function dns(zone: Zone) {
	const all: Zone = { [`_dmarc.${HOME}`]: ['v=DMARC1; p=reject'], ...zone };
	return vi.fn(async (name: string, type: string) => {
		const answer = all[type === 'TXT' ? name : `${type} ${name}`] ?? [];
		if (answer === 'FAILS') throw new Error('timeout');
		return answer;
	}) satisfies DNSQueryFunction;
}

const check = (zone: Zone) => checkSPF(HOME, dns(zone));
const critical = (findings: Finding[]) => findings.filter((f) => f.severity === 'critical');
const HOSTS: Zone = { [`A ${HOME}`]: ['192.0.2.5'], [`AAAA ${HOME}`]: ['2001:db8::5'], [`MX ${HOME}`]: ['10 mx.example.com.'] };
const MX: Zone = { 'A mx.example.com': ['192.0.2.6'], 'AAAA mx.example.com': ['2001:db8::6'] };

/** Rules that let every address of a family send, on their own. */
const EVERY: [string, string, 'IPv4' | 'IPv6', Zone?][] = [
	['ip4 /0', 'ip4:0.0.0.0/0', 'IPv4'],
	['ip4 /0 on any address, with a plus', '+ip4:192.0.2.1/0', 'IPv4'],
	['ip6 /0', 'ip6:::/0', 'IPv6'],
	['two halves of IPv4', 'ip4:0.0.0.0/1 ip4:128.0.0.0/1', 'IPv4'],
	['two halves of IPv4, the other way round', 'ip4:128.0.0.0/1 ip4:0.0.0.0/1', 'IPv4'],
	['two halves of IPv6', 'ip6:::/1 ip6:8000::/1', 'IPv6'],
	['uneven parts that meet', 'ip4:0.0.0.0/1 ip4:128.0.0.0/2 ip4:192.0.0.0/2', 'IPv4'],
	['a/0', 'a:www.host.example/0', 'IPv4', { 'A www.host.example': ['192.0.2.7'] }],
	['a//0', 'a:www.host.example//0', 'IPv6', { 'AAAA www.host.example': ['2001:db8::7'] }],
	['mx/0', 'mx:host.example/0', 'IPv4', { 'MX host.example': ['10 mx.example.com.'], ...MX }],
	['mx//0', 'mx:host.example//0', 'IPv6', { 'MX host.example': ['10 mx.example.com.'], ...MX }],
];

const PLACES: [string, (rule: string) => Zone, string | null][] = [
	['in its own record', (rule) => ({ [HOME]: [`v=spf1 ${rule} -all`] }), null],
	['through an include', (rule) => ({ [HOME]: [`v=spf1 include:${A} -all`], [A]: [`v=spf1 ${rule} -all`] }), A],
	['through a redirect', (rule) => ({ [HOME]: [`v=spf1 redirect=${A}`], [A]: [`v=spf1 ${rule} -all`] }), A],
	[
		'through an include in an include',
		(rule) => ({ [HOME]: [`v=spf1 include:${A} -all`], [A]: [`v=spf1 include:${B} -all`], [B]: [`v=spf1 ${rule} -all`] }),
		B,
	],
];

const NOT_EVERY: [string, Zone][] = [
	['a /1', { [HOME]: ['v=spf1 ip4:0.0.0.0/1 -all'] }],
	['a /8', { [HOME]: ['v=spf1 ip4:10.0.0.0/8 -all'] }],
	['the same half twice', { [HOME]: ['v=spf1 ip4:0.0.0.0/1 ip4:1.2.3.4/1 -all'] }],
	['halves with one address missing', { [HOME]: ['v=spf1 ip4:0.0.0.0/1 ip4:192.0.0.0/2 ip4:128.0.0.0/3 -all'] }],
	['half of each family', { [HOME]: ['v=spf1 ip4:0.0.0.0/1 ip6:8000::/1 -all'] }],
	['an IPv6 /1', { [HOME]: ['v=spf1 ip6:8000::/1 -all'] }],
	['half through an include', { [HOME]: [`v=spf1 include:${A} -all`], [A]: ['v=spf1 ip4:0.0.0.0/1 -all'] }],
	...['-', '~', '?'].map((q): [string, Zone] => [`a /0 with ${q} in front`, { [HOME]: [`v=spf1 ${q}ip4:0.0.0.0/0 -all`] }]),
	['a refusing /0 first', { [HOME]: ['v=spf1 -ip4:0.0.0.0/0 ip4:0.0.0.0/0 -all'] }],
	['a refused range first', { [HOME]: ['v=spf1 -ip4:10.0.0.0/8 ip4:0.0.0.0/0 -all'] }],
	['a /0 after the all', { [HOME]: ['v=spf1 -all ip4:0.0.0.0/0'] }],
	['an include with a minus', { [HOME]: [`v=spf1 -include:${A} -all`], [A]: ['v=spf1 ip4:0.0.0.0/0 -all'] }],
	['a redirect beside an all', { [HOME]: [`v=spf1 redirect=${A} -all`], [A]: ['v=spf1 ip4:0.0.0.0/0 -all'] }],
	['a syntax error in the record', { [HOME]: ['v=spf1 ip4:0.0.0.0/0 ip4:nonsense -all'] }],
	['two SPF records', { [HOME]: ['v=spf1 ip4:0.0.0.0/0 -all', 'v=spf1 -all'] }],
	['a/0 on a name with no address', { [HOME]: ['v=spf1 a/0 -all'] }],
	['a/0 on a name with IPv6 only', { [HOME]: ['v=spf1 a/0 -all'], [`AAAA ${HOME}`]: ['2001:db8::5'] }],
	['a//0 on a name with IPv4 only', { [HOME]: ['v=spf1 a//0 -all'], [`A ${HOME}`]: ['192.0.2.5'] }],
	['mx/0 with no mail server', { [HOME]: ['v=spf1 mx/0 -all'], [`A ${HOME}`]: ['192.0.2.5'] }],
	['mx/0 with a null mail server', { [HOME]: ['v=spf1 mx/0 -all'], [`MX ${HOME}`]: ['0 .'] }],
	['mx/0 when no mail server has an address', { [HOME]: ['v=spf1 mx/0 -all'], [`MX ${HOME}`]: ['10 mx.example.com.'] }],
	['a/24 and mx/1', { [HOME]: ['v=spf1 a/24 mx/1 -all'], ...HOSTS, ...MX }],
	['a/0 on a macro', { [HOME]: ['v=spf1 a:%{i}.example.com/0 -all'] }],
	['a/0 whose lookup failed', { [HOME]: ['v=spf1 a/0 -all'], [`A ${HOME}`]: 'FAILS' }],
	['mx/0 whose lookup failed', { [HOME]: ['v=spf1 mx/0 -all'], [`MX ${HOME}`]: 'FAILS' }],
];

describe('checkSPF on a record whose addresses cover every server', () => {
	describe.each(EVERY)('%s', (_rule, rule, family, extra = {}) => {
		it.each(PLACES)('is reported like +all %s', async (_place, zoneOf, openName) => {
			const result = await check({ ...zoneOf(rule), ...extra });
			const [finding, ...others] = critical(result.findings);

			expect(others).toEqual([]);
			expect(finding).toMatchObject({ category: 'spf', title: `Permissive SPF: every ${family} address`, metadata: { allowsAnySender: true } });
			if (openName) expect(finding.detail).toContain(openName);
			expect(finding.detail).not.toContain('+all');
			expect(spfAllowsAnySender(result)).toBe(true);
			// One fault, one penalty: the score of a direct +all.
			expect(result.score).toBe((await check({ [HOME]: ['v=spf1 +all'] })).score);
		});
	});

	it.each<[string, Zone]>([
		['one half here and one in an include', { [HOME]: [`v=spf1 ip4:0.0.0.0/1 include:${A} -all`], [A]: ['v=spf1 ip4:128.0.0.0/1 -all'] }],
		['one half here and one in a redirect', { [HOME]: [`v=spf1 ip4:0.0.0.0/1 redirect=${A}`], [A]: ['v=spf1 ip4:128.0.0.0/1 -all'] }],
		[
			'one half in each of two includes',
			{ [HOME]: [`v=spf1 include:${A} include:${B} -all`], [A]: ['v=spf1 ip4:0.0.0.0/1 -all'], [B]: ['v=spf1 ip4:128.0.0.0/1 ~all'] },
		],
	])('adds up %s', async (_label, zone) => {
		const result = await check(zone);
		expect(critical(result.findings).map((f) => f.title)).toEqual(['Permissive SPF: every IPv4 address']);
		expect(spfAllowsAnySender(result)).toBe(true);
	});

	it.each(['a/0', 'mx/0', 'a/0//0'])('reads %s on the name whose record holds it', async (term) => {
		expect(spfAllowsAnySender(await check({ [HOME]: [`v=spf1 ${term} -all`], ...HOSTS, ...MX }))).toBe(true);
		const included = { [HOME]: [`v=spf1 include:${A} -all`], [A]: [`v=spf1 ${term} -all`] };
		expect(spfAllowsAnySender(await check({ ...included, ...HOSTS, ...MX }))).toBe(false);
	});

	it.each(NOT_EVERY)('does not mark %s', async (_label, zone) => {
		const result = await check(zone);
		expect(critical(result.findings)).toEqual([]);
		expect(spfAllowsAnySender(result)).toBe(false);
	});

	// A receiver matches the range before it reaches the term that would fail.
	it('marks a /0 that comes before an include with no SPF record', async () => {
		expect(spfAllowsAnySender(await check({ [HOME]: ['v=spf1 ip4:0.0.0.0/0 include:none.example -all'] }))).toBe(true);
		expect(spfAllowsAnySender(await check({ [HOME]: ['v=spf1 include:none.example ip4:0.0.0.0/0 -all'] }))).toBe(false);
	});

	it('keeps the finding for another broad range beside the open one', async () => {
		const result = await check({ [HOME]: ['v=spf1 ip4:0.0.0.0/0 ip6:2000::/3 -all'] });
		expect(result.findings.map((f) => f.title)).toEqual(['Permissive SPF: every IPv4 address', 'Overly broad IPv6 range']);
	});

	it('reports a direct +all once, as before, beside a /0', async () => {
		const result = await check({ [HOME]: ['v=spf1 ip4:0.0.0.0/0 +all'] });
		expect(critical(result.findings).map((f) => f.title)).toEqual(['Permissive SPF: +all']);
		expect(result.score).toBe(35);
	});

	it('says the record was only partly checked when the address of a/0 could not be read', async () => {
		const result = await check({ [HOME]: ['v=spf1 a/0 -all'], [`A ${HOME}`]: 'FAILS' });
		const configured = result.findings.find((f) => f.title === 'SPF record configured');
		expect(configured?.detail).toContain('only partly checked');
		expect(configured?.metadata?.unreadableTargets).toEqual([HOME]);
	});

	it('looks up no address for a record without a /0 on a or mx', async () => {
		const query = dns({ [HOME]: ['v=spf1 a mx a/24 ip4:0.0.0.0/0 -a:www.host.example/0 -all'], ...HOSTS, ...MX });
		await checkSPF(HOME, query);
		expect(query.mock.calls.filter(([, type]) => type !== 'TXT')).toEqual([]);
	});

	it('stops looking up addresses after ten lookups, and claims nothing then', async () => {
		const names = Array.from({ length: 12 }, (_, i) => `a:h${i}.example/0`);
		const zone: Zone = { [HOME]: [`v=spf1 ${names.slice(0, 9).join(' ')} include:${A} -all`], [A]: [`v=spf1 ${names.slice(9).join(' ')} -all`] };
		const query = dns(zone);
		expect(spfAllowsAnySender(await checkSPF(HOME, query))).toBe(false);
		expect(query.mock.calls.filter(([, type]) => type !== 'TXT').length).toBeLessThanOrEqual(10);
	});

	it('claims nothing about a/0 for a caller that did not look up addresses', () => {
		const observed = (record: string) => new Map([[HOME, observeSpfRecord([record])]]);
		expect(findOpenSpfPath(HOME, observed('v=spf1 a/0 -all'))).toBeUndefined();
		expect(findOpenSpfPath(HOME, observed('v=spf1 ip4:0.0.0.0/0 -all'))).toEqual([HOME]);
	});
});
