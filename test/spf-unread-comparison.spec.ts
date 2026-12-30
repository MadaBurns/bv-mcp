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

beforeEach(() => IN_MEMORY_CACHE.clear());
afterEach(() => restore());

/** example.com publishes `record`; b.example answers its TXT lookup with `target`, and c.example with `other`. */
function mockDomain(record: string | string[], target: string | 'SERVFAIL', other = READ) {
	const zone: Record<string, string[]> = {
		'example.com TXT': [record].flat().map((text) => `"${text}"`),
		'c.example TXT': [`"${other}"`],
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
		if (name === 'b.example' && target === 'SERVFAIL') return Promise.resolve(createDohResponse([{ name, type }], [], { status: 2 }));
		const answers = (zone[`${name} ${label}`] ?? []).map((data) => ({ name, type, TTL: 300, data }));
		return Promise.resolve(createDohResponse([{ name, type }], answers));
	});
}

const scan = (record: string | string[], target: string, other?: string) => {
	mockDomain(record, target, other);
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
	type Zone = [record: string | string[], target: string, other?: string];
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

	it('a problem inside an include that was read each time is a real change', async () => {
		const opened: Zone = [BOTH, READ, 'v=spf1 +all'];
		expect(await step([BOTH, 'SERVFAIL'], opened)).toEqual({ verdict: 'regressing', worse: ['Permissive SPF: +all'], measured: [] });
		expect(await step(opened, opened)).toEqual(SAME);
	});
});
