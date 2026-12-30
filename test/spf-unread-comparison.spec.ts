// SPDX-License-Identifier: BUSL-1.1

/** An SPF fault behind an include or redirect, found by the real check, around a scan whose lookup of that name fails. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { handleToolsCall } from '../src/handlers/tools';
import { buildStructuredScanResult, scanDomain } from '../src/tools/scan-domain';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import type { DriftReport } from '../src/tools/analyze-drift';
import { createDohResponse, httpResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
const TYPES: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16 };

beforeEach(() => {
	IN_MEMORY_CACHE.clear();
	// Every lookup opens a deadline that stays until it passes, and the runtime allows 10,000 at a time. The answers here come at once.
	vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => new AbortController().signal);
});
afterEach(() => {
	vi.restoreAllMocks();
	restore();
});

/** example.com publishes `record`; b.example answers its TXT lookup with `target`, and c.example with `other`. The address lookup of `down` fails. */
function mockDomain(record: string | string[], target: string | 'SERVFAIL', other = READ, down?: string) {
	const zone: Record<string, string[]> = {
		'example.com TXT': [record].flat().map((text) => `"${text}"`),
		'c.example TXT': [`"${other}"`],
		'b.example A': ['192.0.2.2'],
		'c.example A': ['192.0.2.3'],
		'c.example MX': ['10 c.example.'],
		'b.example TXT': target === '' ? [] : [`"${target}"`],
		'example.com NS': ['ns1.example.com.', 'ns2.example.com.'],
		'example.com MX': ['10 mail.example.com.'],
		'example.com A': ['192.0.2.1'],
	};
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
		const name = url.searchParams.get('name')?.replace(/\.$/, '');
		if (!name) return Promise.resolve(httpResponse('OK'));
		const asked = url.searchParams.get('type') ?? 'A';
		const label = Object.keys(TYPES).find((key) => key === asked || String(TYPES[key]) === asked) ?? asked;
		const type = TYPES[label] ?? Number(asked);
		if ((name === 'b.example' && target === 'SERVFAIL') || (name === down && label === 'A'))
			return Promise.resolve(createDohResponse([{ name, type }], [], { status: 2 }));
		const answers = (zone[`${name} ${label}`] ?? []).map((data) => ({ name, type, TTL: 300, data }));
		return Promise.resolve(createDohResponse([{ name, type }], answers));
	});
}

const scan = (record: string | string[], target: string, other?: string, down?: string) => {
	mockDomain(record, target, other, down);
	return scanDomain('example.com', undefined, { forceRefresh: true });
};
const INCLUDE = 'v=spf1 include:b.example ~all';
const REDIRECT = 'v=spf1 redirect=b.example';
const READ = 'v=spf1 ip4:192.0.2.0/24 -all';

describe.each([
	['Permissive SPF: +all', INCLUDE, 'v=spf1 +all'],
	['SPF redirect points to a name without SPF', REDIRECT, ''],
])('%s', (title, record, fault) => {
	const drift = async (target: string) => {
		const baseline = JSON.stringify(buildStructuredScanResult(await scan(record, fault)));
		mockDomain(record, target);
		const args = { domain: 'example.com', baseline, force_refresh: true };
		const result = await handleToolsCall({ name: 'analyze_drift', arguments: args });
		const report = result.structuredContent as { improvements: { title: string }[]; unreadSpfTargets?: string[] };
		return { resolved: report.improvements.map((f) => f.title), unread: report.unreadSpfTargets };
	};

	it('stays open in drift while the name behind it is unread', async () => {
		const { resolved, unread } = await drift('SERVFAIL');
		expect(resolved).not.toContain(title);
		expect(unread).toEqual(['b.example']);
	});

	it('is resolved in drift once that name was read without it', async () => {
		const { resolved, unread } = await drift(READ);
		expect(resolved).toContain(title);
		expect(unread).toBeUndefined();
	});

	it('is newly measured, not new, when the earlier scan could not read that name', async () => {
		const baseline = JSON.stringify(buildStructuredScanResult(await scan(record, 'SERVFAIL')));
		mockDomain(record, fault);
		const args = { domain: 'example.com', baseline, force_refresh: true };
		const report = (await handleToolsCall({ name: 'analyze_drift', arguments: args })).structuredContent;
		expect(report).toMatchObject({ classification: 'inconclusive', regressions: [], newlyMeasured: [{ title }] });
	});

	it('is listed as not measured in the saved scan of a tenant', async () => {
		expect(toTenantScanSnapshot(await scan(record, 'SERVFAIL')).unmeasured).toContain('spf');
		const read = toTenantScanSnapshot(await scan(record, READ)).unmeasured ?? [];
		expect(read.filter((entry) => entry.startsWith('spf'))).toEqual([]);
	});
});

/** Scan A cannot read b.example. B and C read everything and find the same DNS. */
describe('three scans in a row, the first with an unread include', () => {
	type Zone = [record: string | string[], target: string, other?: string, down?: string];
	const step = async (before: Zone, after: Zone) => {
		const baseline = JSON.stringify(buildStructuredScanResult(await scan(...before)));
		mockDomain(...after);
		const args = { domain: 'example.com', baseline, force_refresh: true };
		const report = (await handleToolsCall({ name: 'analyze_drift', arguments: args })).structuredContent as unknown as DriftReport;
		const titles = (list: { title: string }[] = []) => list.map((f) => f.title);
		return { verdict: report.classification, worse: titles(report.regressions), measured: titles(report.newlyMeasured) };
	};
	const SAME = { verdict: 'stable', worse: [], measured: [] };
	const BOTH = 'v=spf1 include:b.example include:c.example ~all';
	const lookups = (count: number) => Array.from({ length: count }, (_, i) => `exists:n${i}.example`).join(' ');

	it.each<[string, Zone, string, string?]>([
		['no record any more', [[], READ], 'No SPF record found'],
		['a second record', [[INCLUDE, READ], READ], 'Multiple SPF records'],
		['its own +all', ['v=spf1 include:b.example +all', READ], 'Permissive SPF: +all', 'mixed'],
		['no ending of its own', ['v=spf1 include:b.example', READ], "No 'all' mechanism", 'mixed'],
		['an own range that is open, and no include', ['v=spf1 ip4:0.0.0.0/0 ~all', READ], 'Permissive SPF: every IPv4 address'],
		['too many lookups of its own, and no include', [`v=spf1 ${lookups(11)} ~all`, READ], 'Too many DNS lookups'],
	])('a change in the own record is a real change: %s', async (_label, changed, title, verdict = 'regressing') => {
		expect(await step([INCLUDE, 'SERVFAIL'], changed)).toEqual({ verdict, worse: [title], measured: [] });
		expect(await step(changed, changed)).toEqual(SAME);
	});

	it.each<[string, Zone]>([
		['Permissive SPF: +all', [INCLUDE, 'v=spf1 +all']],
		['Permissive SPF: every IPv4 address', [INCLUDE, 'v=spf1 ip4:0.0.0.0/0 -all']],
		['Circular SPF include detected', [INCLUDE, 'v=spf1 include:example.com -all']],
		['Too many DNS lookups', [INCLUDE, `v=spf1 ${lookups(11)} -all`]],
		['SPF lookup budget near limit', [INCLUDE, `v=spf1 ${lookups(8)} -all`]],
		['SPF include points to a name without SPF', [INCLUDE, '']],
	])('a problem inside the unread include is newly measured: %s', async (title, zone) => {
		expect(await step([zone[0], 'SERVFAIL'], zone)).toEqual({ verdict: 'inconclusive', worse: [], measured: [title] });
		expect(await step(zone, zone)).toEqual(SAME);
	});

	/** `~all` with the terms given, while the address of `down` cannot be looked up. */
	const failing = (terms: string, down: string): Zone => [`v=spf1 ${terms} ~all`, READ, READ, down];

	it.each<[string, Zone, Zone, string, string?]>([
		['+all after an unread a/0', failing('a/0', 'example.com'), ['v=spf1 +all', READ], 'Permissive SPF: +all', 'mixed'],
		['+all beside the a/0 that was unread', failing('a/0', 'example.com'), ['v=spf1 a/0 +all', READ], 'Permissive SPF: +all', 'mixed'],
		[
			'an own range beside the include',
			[INCLUDE, 'SERVFAIL'],
			['v=spf1 include:b.example ip4:0.0.0.0/0 ~all', READ],
			'Permissive SPF: every IPv4 address',
		],
		[
			'an own a/0 beside the include',
			[INCLUDE, 'SERVFAIL'],
			['v=spf1 include:b.example a/0 ~all', READ],
			'Permissive SPF: every IPv4 address',
		],
		[
			'another host than the unread one',
			failing('a:b.example/0', 'b.example'),
			['v=spf1 a:c.example/0 ~all', READ],
			'Permissive SPF: every IPv4 address',
		],
		[
			'too many own lookups after an unread a/0',
			failing('a/0', 'example.com'),
			[`v=spf1 ${lookups(11)} ~all`, READ],
			'Too many DNS lookups',
		],
		[
			'too many own lookups beside the include',
			[INCLUDE, 'SERVFAIL'],
			[`v=spf1 include:b.example ${lookups(11)} ~all`, READ],
			'Too many DNS lookups',
		],
		[
			'an include of the domain itself',
			[INCLUDE, 'SERVFAIL'],
			['v=spf1 include:b.example include:example.com ~all', READ],
			'Circular SPF include detected',
		],
	])(
		'an own change that the unread name cannot have hidden is a real change: %s',
		async (_label, before, changed, title, verdict = 'regressing') => {
			expect(await step(before, changed)).toEqual({ verdict, worse: [title], measured: [] });
			expect(await step(changed, changed)).toEqual(SAME);
		},
	);

	it.each([
		['the domain itself', 'a/0', 'example.com'],
		['another host', 'a:b.example/0', 'b.example'],
		['another host, written with capitals and a dot', 'a:B.Example./0', 'b.example'],
		['another host beside an include', 'a:b.example/0 include:c.example', 'b.example'],
	])('an unchanged open range is newly measured when its host becomes readable: %s', async (_label, terms, down) => {
		const same: Zone = [`v=spf1 ${terms} ~all`, READ];
		const title = 'Permissive SPF: every IPv4 address';
		expect(await step(failing(terms, down), same)).toEqual({ verdict: 'inconclusive', worse: [], measured: [title] });
		expect(await step(same, same)).toEqual(SAME);
	});

	const OPEN = 'v=spf1 ip4:0.0.0.0/0 -all';
	const RANGE = 'Permissive SPF: every IPv4 address';
	const own = (terms: string, other = READ, down?: string): Zone => [`v=spf1 ${terms}`, 'SERVFAIL', other, down];

	it.each<[string, Zone, Zone, string, string?]>([
		['a host', own('a:b.example/0 ~all'), own('a:b.example/0 a:c.example/0 ~all'), RANGE],
		['a mail host', own('mx:b.example/0 ~all'), own('mx:b.example/0 mx:c.example/0 ~all'), RANGE],
		['an include, and another opens a range', own('include:b.example ~all'), own('include:b.example include:c.example ~all', OPEN), RANGE],
		['a redirect, and an include opens a range', own('redirect=b.example'), own('include:c.example redirect=b.example', OPEN), RANGE],
		['a redirect, and a host opens a range', own('redirect=b.example'), own('a:c.example/0 redirect=b.example'), RANGE],
		[
			'an include, and another needs too many lookups',
			own('include:b.example ~all'),
			own('include:b.example include:c.example ~all', `v=spf1 ${lookups(11)} -all`),
			'Too many DNS lookups',
		],
		[
			'an include, and another leads back',
			own('include:b.example ~all'),
			own('include:b.example include:c.example ~all', 'v=spf1 include:example.com -all'),
			'Circular SPF include detected',
		],
		[
			'an include, and another names a domain without SPF',
			own('include:b.example ~all'),
			own('include:b.example include:c.example ~all', 'v=spf1 include:d.example -all'),
			'SPF include points to a name without SPF',
			'inconclusive',
		],
		[
			'two hosts',
			own('a:b.example/0 a/0 ~all', READ, 'example.com'),
			own('a:b.example/0 a/0 a:c.example/0 ~all', READ, 'example.com'),
			RANGE,
		],
		[
			'one of two hosts, and the other is gone',
			own('a:b.example/0 a/0 ~all', READ, 'example.com'),
			own('a:b.example/0 a:c.example/0 ~all'),
			RANGE,
		],
	])(
		'a name that is still unread is not the cause of a new problem: %s',
		async (_label, before, changed, title, verdict = 'regressing') => {
			expect(await step(before, changed)).toEqual({ verdict, worse: [title], measured: [] });
			expect(await step(changed, changed)).toMatchObject({ worse: [], measured: [] });
		},
	);

	it.each<[string, Zone, Zone, string]>([
		['the other of two hosts', own('a:b.example/0 a/0 ~all', READ, 'example.com'), own('a:b.example/0 a/0 ~all'), RANGE],
		[
			'the record of a name whose address stays unread',
			own('include:b.example a:b.example/0 ~all'),
			['v=spf1 include:b.example a:b.example/0 ~all', `v=spf1 ${lookups(11)} -all`, READ, 'b.example'],
			'Too many DNS lookups',
		],
	])('a problem is newly measured when one name became readable and another did not: %s', async (_label, before, after, title) => {
		expect(await step(before, after)).toEqual({ verdict: 'inconclusive', worse: [], measured: [title] });
	});

	it('an open range in a record too long to keep whole is newly measured, as its cause is not known', async () => {
		const long = `v=spf1 ${Array.from({ length: 40 }, (_, i) => `ip4:192.0.2.${i}`).join(' ')} include:b.example ip4:0.0.0.0/0 ~all`;
		expect(await step([INCLUDE, 'SERVFAIL'], [long, READ])).toMatchObject({
			worse: ['TXT RRset exceeds UDP limit'],
			measured: ['Permissive SPF: every IPv4 address'],
		});
	});

	it('a problem inside an include that was read each time is a real change', async () => {
		const opened: Zone = [BOTH, READ, 'v=spf1 +all'];
		expect(await step([BOTH, 'SERVFAIL'], opened)).toEqual({ verdict: 'regressing', worse: ['Permissive SPF: +all'], measured: [] });
		expect(await step(opened, opened)).toEqual(SAME);
	});
});

describe('a baseline whose list of unread names is malformed', () => {
	const MALFORMED = ['b.example', '', 7, true, null, {}, [7], [null], [''], ['  '], ['b.example', 7], [['b.example']]];
	const compare = async (edit: (saved: Record<string, unknown>) => unknown) => {
		const saved = JSON.parse(JSON.stringify(buildStructuredScanResult(await scan(INCLUDE, READ)))) as Record<string, unknown>;
		const args = { domain: 'example.com', baseline: JSON.stringify(edit(saved)), force_refresh: true };
		const result = await handleToolsCall({ name: 'analyze_drift', arguments: args });
		return { refused: result.isError === true, text: JSON.stringify(result.content) };
	};
	const bare = ({ score, grade, categoryScores, findings }: Record<string, unknown>) => ({
		overall: score,
		grade,
		categoryScores,
		findings,
	});

	it.each(MALFORMED.map((marker) => [JSON.stringify(marker), marker]))('is refused with the reason: %s', async (_label, marker) => {
		for (const shape of [(saved: Record<string, unknown>) => saved, bare]) {
			const { refused, text } = await compare((saved) => ({ ...shape(saved), unreadSpfTargets: marker }));
			expect(refused).toBe(true);
			expect(text).toContain('Invalid baseline: unreadSpfTargets must be a list of names');
		}
	});

	it.each([[undefined], [[]], [['b.example']]])('is accepted when it is well formed: %j', async (marker) => {
		for (const shape of [(saved: Record<string, unknown>) => saved, bare]) {
			expect((await compare((saved) => ({ ...shape(saved), unreadSpfTargets: marker }))).refused).toBe(false);
		}
	});
});
