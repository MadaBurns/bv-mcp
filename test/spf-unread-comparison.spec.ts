// SPDX-License-Identifier: BUSL-1.1

/** An SPF fault behind an include or redirect, found by the real check, around a scan whose lookup of that name fails. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { handleToolsCall } from '../src/handlers/tools';
import { buildStructuredScanResult, scanDomain } from '../src/tools/scan-domain';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import { compareBaseline } from '../src/tools/compare-baseline';
import type { DriftReport } from '../src/tools/analyze-drift';
import { unreadSpfTargets } from '../src/lib/partly-measured';
import { isUnreadSpfMarker } from '../src/lib/scan-coverage';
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

/** example.com publishes `record`; b.example answers its TXT lookup with `target`, and c.example with `other`. The lookup `down`, such as `b.example A`, fails. */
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
		if ((name === 'b.example' && target === 'SERVFAIL') || `${name} ${label}` === down)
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

	it('is a regression that may be older when the earlier scan could not read that name', async () => {
		const baseline = JSON.stringify(buildStructuredScanResult(await scan(record, 'SERVFAIL')));
		mockDomain(record, fault);
		const args = { domain: 'example.com', baseline, force_refresh: true };
		const report = (await handleToolsCall({ name: 'analyze_drift', arguments: args })).structuredContent;
		expect(report?.regressions).toEqual([expect.objectContaining({ title, evidence: 'incomplete_before' })]);
		expect(report).not.toHaveProperty('newlyMeasured');
	});

	it('does not meet a policy that needs SPF or limits critical findings while that name is unread', async () => {
		const spfOnly = async (target: string) => {
			const result = await scan(record, target);
			const checks = result.checks.filter(({ category }) => category === 'spf');
			return compareBaseline({ ...result, checks }, { require_spf: true, max_critical_findings: 0 });
		};
		expect(await spfOnly('SERVFAIL')).toMatchObject({
			passed: null,
			violations: [],
			inconclusiveRules: ['require_spf', 'max_critical_findings'],
		});
		expect((await spfOnly(READ)).passed).toBe(true);
	});

	it('is listed as not measured in the saved scan of a tenant', async () => {
		expect(toTenantScanSnapshot(await scan(record, 'SERVFAIL')).unmeasured).toContain('spf');
		const read = toTenantScanSnapshot(await scan(record, READ)).unmeasured ?? [];
		expect(read.filter((entry) => entry.startsWith('spf'))).toEqual([]);
	});
});

/** The first scan cannot read all of SPF. The second one replaces it as the baseline of a third, which finds the same DNS. */
describe('a new SPF problem after a scan that could not read all of SPF', () => {
	type Zone = [record: string | string[], target: string, other?: string, down?: string];
	const step = async (before: Zone, after: Zone) => {
		const baseline = JSON.stringify(buildStructuredScanResult(await scan(...before)));
		mockDomain(...after);
		const args = { domain: 'example.com', baseline, force_refresh: true };
		const report = (await handleToolsCall({ name: 'analyze_drift', arguments: args })).structuredContent as unknown as DriftReport;
		expect(report).not.toHaveProperty('newlyMeasured');
		return {
			verdict: report.classification,
			worse: report.regressions.map((f) => f.title),
			mayBeOlder: report.regressions.filter((f) => f.evidence === 'incomplete_before').map((f) => f.title),
		};
	};
	const lookups = (count: number) => Array.from({ length: count }, (_, i) => `exists:n${i}.example`).join(' ');
	/** The domain's record ends in `~all` after `terms`. */
	const zone = (terms: string, target = READ, other = READ, down?: string): Zone => [`v=spf1 ${terms} ~all`, target, other, down];
	const OPEN = 'v=spf1 ip4:0.0.0.0/0 -all';
	const RANGE4 = 'Permissive SPF: every IPv4 address';
	const RANGE6 = 'Permissive SPF: every IPv6 address';
	const ALL = 'Permissive SPF: +all';
	const MANY = 'Too many DNS lookups';
	const LOOP = 'Circular SPF include detected';
	const NO_SPF = 'SPF include points to a name without SPF';
	const HOST_AND_INCLUDE = 'a:b.example/0 include:c.example';
	const unreadHost = zone(HOST_AND_INCLUDE, READ, READ, 'b.example A');

	it.each<[string, Zone, Zone, string[]]>([
		// The names the first scan could not read hid nothing here, or not only this.
		['an include opens IPv6 beside a host that was unread', unreadHost, zone(HOST_AND_INCLUDE, READ, 'v=spf1 ip6:::/0 -all'), [RANGE6]],
		['an include needs too many lookups beside it', unreadHost, zone(HOST_AND_INCLUDE, READ, `v=spf1 ${lookups(11)} -all`), [RANGE4, MANY]],
		['an include leads back beside it', unreadHost, zone(HOST_AND_INCLUDE, READ, 'v=spf1 include:example.com -all'), [RANGE4, LOOP]],
		[
			'the include changes to +all while the host of that name was unread',
			zone('include:b.example a:b.example/0', READ, READ, 'b.example A'),
			zone('include:b.example a:b.example/0', 'v=spf1 +all'),
			[ALL],
		],
		[
			'the unread mail host has no mail server, and another host is open',
			zone('mx:b.example/0', READ, READ, 'b.example MX'),
			zone('mx:b.example/0 a:c.example/0'),
			[RANGE4],
		],
		[
			'two unread hosts, one now without an address, and another host is open',
			zone('a:b.example/0 a:d.example/0', 'SERVFAIL', READ, 'd.example A'),
			zone('a:b.example/0 a:d.example/0 a:c.example/0', 'SERVFAIL'),
			[RANGE4],
		],
		[
			'two hosts that stay unread, and another host is open',
			zone('a:b.example/0 a/0', 'SERVFAIL', READ, 'example.com A'),
			zone('a:b.example/0 a/0 a:c.example/0', 'SERVFAIL', READ, 'example.com A'),
			[RANGE4],
		],
		[
			'a host that stays unread, and another is open',
			zone('a:b.example/0', 'SERVFAIL'),
			zone('a:b.example/0 a:c.example/0', 'SERVFAIL'),
			[RANGE4],
		],
		[
			'an include that was read each time',
			zone('include:b.example include:c.example', 'SERVFAIL'),
			zone('include:b.example include:c.example', READ, 'v=spf1 +all'),
			[ALL],
		],
		['an own range beside the include', zone('include:b.example', 'SERVFAIL'), zone('include:b.example ip4:0.0.0.0/0'), [RANGE4]],
		['another host than the unread one', zone('a:b.example/0', 'SERVFAIL'), zone('a:c.example/0'), [RANGE4]],
		// The unread name hid these.
		['+all behind the include', zone('include:b.example', 'SERVFAIL'), zone('include:b.example', 'v=spf1 +all'), [ALL]],
		['an open range behind the include', zone('include:b.example', 'SERVFAIL'), zone('include:b.example', OPEN), [RANGE4]],
		[
			'a loop behind the include',
			zone('include:b.example', 'SERVFAIL'),
			zone('include:b.example', 'v=spf1 include:example.com -all'),
			[LOOP],
		],
		[
			'too many lookups behind the include',
			zone('include:b.example', 'SERVFAIL'),
			zone('include:b.example', `v=spf1 ${lookups(11)} -all`),
			[MANY],
		],
		[
			'nearly too many lookups behind the include',
			zone('include:b.example', 'SERVFAIL'),
			zone('include:b.example', `v=spf1 ${lookups(8)} -all`),
			['SPF lookup budget near limit'],
		],
		['no SPF behind the include', zone('include:b.example', 'SERVFAIL'), zone('include:b.example', ''), [NO_SPF]],
		['an open host', zone('a:b.example/0', 'SERVFAIL'), zone('a:b.example/0'), [RANGE4]],
		['an open host written with capitals and a dot', zone('a:B.Example./0', 'SERVFAIL'), zone('a:B.Example./0'), [RANGE4]],
		[
			'+all behind an include after an unread one with a qualifier',
			zone('?include:b.example include:c.example', 'SERVFAIL', 'v=spf1 +all'),
			zone('?include:b.example include:c.example', READ, 'v=spf1 +all'),
			[ALL],
		],
	])('is a regression that may be older: %s', async (_label, before, after, titles) => {
		const first = await step(before, after);
		expect(first.worse).toEqual(expect.arrayContaining(titles));
		expect(first.mayBeOlder).toEqual(titles);
		if (titles[0] !== NO_SPF) expect(['regressing', 'mixed']).toContain(first.verdict);
		expect((await step(after, after)).worse).toEqual([]);
	});

	it.each<[string, Zone, string, string?]>([
		['no record any more', [[], READ], 'No SPF record found'],
		['a second record', [[INCLUDE, READ], READ], 'Multiple SPF records'],
		['its own +all', ['v=spf1 include:b.example +all', READ], ALL, 'mixed'],
		['no ending of its own', ['v=spf1 include:b.example', READ], "No 'all' mechanism", 'mixed'],
		['an own range that is too broad', zone('include:b.example ip4:192.0.0.0/8'), 'Overly broad IP range'],
	])('carries no mark when only the own record can show it: %s', async (_label, changed, title, verdict = 'regressing') => {
		expect(await step([INCLUDE, 'SERVFAIL'], changed)).toEqual({ verdict, worse: [title], mayBeOlder: [] });
		expect(await step(changed, changed)).toEqual({ verdict: 'stable', worse: [], mayBeOlder: [] });
	});

	it('carries no mark when the earlier scan read all of SPF', async () => {
		expect(await step([INCLUDE, READ], [INCLUDE, 'v=spf1 +all'])).toMatchObject({ worse: [ALL], mayBeOlder: [] });
	});

	it('shows a problem that another one had covered as soon as that one is fixed', async () => {
		const both = zone(HOST_AND_INCLUDE, READ, 'v=spf1 ip6:::/0 -all');
		expect((await step(unreadHost, both)).worse).toEqual([RANGE6]);
		expect((await step(both, zone(HOST_AND_INCLUDE))).worse).toEqual([RANGE4]);
	});
});

/** What a scan writes as unread is what the comparison accepts. */
describe('the unread names that a scan writes', () => {
	it.each([
		['b.example', 'b.example'],
		['B.example.', 'b.example'],
		['_spf.b-1.example', '_spf.b-1.example'],
		['b.example/24', 'unknown'],
		['b..example', 'unknown'],
		['*.b.example', 'unknown'],
		[`${'x'.repeat(64)}.example`, 'unknown'],
	])('%s is written as %s', async (name, written) => {
		expect(unreadSpfTargets([{ category: 'spf', metadata: { unreadableTargets: [name.toLowerCase()] } }])).toEqual([written]);
		expect(isUnreadSpfMarker([written])).toBe(true);
	});

	it('names one name once', () => {
		expect(unreadSpfTargets([{ category: 'spf', metadata: { unreadableTargets: ['b.example', 'b.example.'] } }])).toEqual(['b.example']);
	});
});

describe('a baseline whose list of unread names is malformed', () => {
	const MALFORMED = [
		'b.example',
		'',
		7,
		true,
		null,
		{},
		[7],
		[null],
		[''],
		['  '],
		['b.example', 7],
		[['b.example']],
		['not a name'],
		['b.example c.example'],
		['b.example..'],
		['.'],
		[' b.example'],
		['b..example'],
		['.b.example'],
		['b.example/24'],
		['b.example', 'c.example..'],
		['x'.repeat(254)],
	];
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

	it.each([[undefined], [[]], [['b.example']], [['b.example.']], [['b.example', '_spf.c.example.']]])(
		'is accepted when it is well formed: %j',
		async (marker) => {
			for (const shape of [(saved: Record<string, unknown>) => saved, bare]) {
				expect((await compare((saved) => ({ ...shape(saved), unreadSpfTargets: marker }))).refused).toBe(false);
			}
		},
	);
});

describe('a scan that 3.142.1 or 3.142.2 saved', () => {
	it.each([true, false])('is accepted with a dot at the end of a name, in both shapes: whole result %s', async (whole) => {
		const record = 'v=spf1 include:b.example. ~all';
		const saved = JSON.parse(JSON.stringify(buildStructuredScanResult(await scan(record, 'SERVFAIL')))) as Record<string, unknown>;
		saved.unreadSpfTargets = ['b.example.'];
		const { score, grade, categoryScores, findings, unreadSpfTargets: unread } = saved;
		const baseline = JSON.stringify(whole ? saved : { overall: score, grade, categoryScores, findings, unreadSpfTargets: unread });
		mockDomain(record, 'v=spf1 +all');
		const result = await handleToolsCall({ name: 'analyze_drift', arguments: { domain: 'example.com', baseline, force_refresh: true } });
		expect(result.isError).toBeFalsy();
		const report = result.structuredContent as unknown as DriftReport;
		expect(report.regressions).toEqual([expect.objectContaining({ title: 'Permissive SPF: +all', evidence: 'incomplete_before' })]);
	});
});

describe('a baseline without usable category scores', () => {
	const compare = async (saved: Record<string, unknown>) => {
		const args = { domain: 'example.com', baseline: JSON.stringify(saved), force_refresh: true };
		const result = await handleToolsCall({ name: 'analyze_drift', arguments: args });
		return {
			refused: result.isError === true,
			text: JSON.stringify(result.content),
			report: result.structuredContent as unknown as DriftReport,
		};
	};
	const bare = ({ score, grade, categoryScores, findings }: Record<string, unknown>) => ({
		overall: score,
		grade,
		categoryScores,
		findings,
	});
	const saved = async () => JSON.parse(JSON.stringify(buildStructuredScanResult(await scan(INCLUDE, READ)))) as Record<string, unknown>;

	it.each([[undefined], [null], [{}], [[]], [[50]], ['spf'], [{ spf: '100' }], [{ spf: 100, dmarc: 'x' }], [{ other: 100 }]])(
		'is refused with the reason: %j',
		async (categoryScores) => {
			const complete = await saved();
			mockDomain('v=spf1 +all', READ);
			for (const shape of [(scanned: Record<string, unknown>) => scanned, bare]) {
				const { refused, text } = await compare({ ...shape(complete), categoryScores });
				expect(refused).toBe(true);
				expect(text).toContain('Invalid baseline: categoryScores must give');
			}
		},
	);

	it('shows a direct +all when they are there, also beside a category that was not measured', async () => {
		const complete = await saved();
		mockDomain('v=spf1 +all', READ);
		for (const shape of [(scanned: Record<string, unknown>) => scanned, bare]) {
			const shaped = shape(complete);
			const { report } = await compare({ ...shaped, categoryScores: { ...(shaped.categoryScores as object), ssl: null } });
			expect(report.regressions.map((f) => f.title)).toContain('Permissive SPF: +all');
			expect(report.categoryDeltas).not.toHaveProperty('ssl');
		}
	});

	it.each([[{ spf: null }], [{ spf: null, dmarc: 100 }]])('shows a new +all beside an overall score with %j', async (categoryScores) => {
		const complete = await saved();
		mockDomain('v=spf1 +all', READ);
		const { refused, report } = await compare({ ...bare(complete), categoryScores });
		expect(refused).toBe(false);
		expect(report.regressions.map((f) => f.title)).toContain('Permissive SPF: +all');
		expect(['regressing', 'mixed']).toContain(report.classification);
		expect(report.categoryDeltas).not.toHaveProperty('spf');
	});

	it('refuses a saved scan that measured no category', async () => {
		const { refused, text } = await compare({ ...(await saved()), categoryScores: { spf: null } });
		expect(refused).toBe(true);
		expect(text).toContain('Invalid baseline: categoryScores must give');
	});
});
