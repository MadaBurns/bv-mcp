// SPDX-License-Identifier: BUSL-1.1

/** An SPF fault behind an include or redirect, found by the real check, around a scan whose lookup of that name fails. */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { handleToolsCall } from '../src/handlers/tools';
import { buildStructuredScanResult, scanDomain } from '../src/tools/scan-domain';
import { toTenantScanSnapshot } from '../src/tenants/scan-snapshot';
import { createDohResponse, httpResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
const TYPES: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16 };

beforeEach(() => IN_MEMORY_CACHE.clear());
afterEach(() => restore());

/** example.com publishes `record`; b.example answers its TXT lookup with `target`. */
function mockDomain(record: string, target: string | 'SERVFAIL') {
	const zone: Record<string, string[]> = {
		'example.com TXT': [`"${record}"`],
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

const scan = (record: string, target: string) => {
	mockDomain(record, target);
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
