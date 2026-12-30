// SPDX-License-Identifier: BUSL-1.1

/**
 * An SPF include whose lookup did not complete. What it authorizes is unknown, so a direct call
 * must not read as a clean pass, and a scan must name it and must not be cached as complete. The
 * domain's own record was read, so inside a scan SPF keeps its score.
 */

import { createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import worker from '../src';
import type { CheckResult, Finding } from '../src/lib/scoring';
import { buildCheckResult, computeScanScore, createFinding } from '../src/lib/scoring';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { handleToolsCall } from '../src/handlers/tools';
import { scanDomain, type ScanDomainResult } from '../src/tools/scan-domain';
import { buildStructuredScanResult, formatScanReport } from '../src/tools/scan/format-report';
import { createDohResponse, httpResponse, setupFetchMock } from './helpers/dns-mock';

const { restore } = setupFetchMock();
const TYPES: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16 };
const NOTE = /SPF was only partly checked.*b\.example/;

beforeEach(() => IN_MEMORY_CACHE.clear());
afterEach(() => restore());

/** A mail domain whose SPF record includes b.example, which answers with `include`. */
function mockDomain(record: string, include: string | 'SERVFAIL') {
	const zone: Record<string, string[]> = {
		'example.com TXT': [`"${record}"`],
		'_dmarc.example.com TXT': ['"v=DMARC1; p=reject"'],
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
		if (name === 'b.example' && include === 'SERVFAIL') return Promise.resolve(createDohResponse([{ name, type }], [], { status: 2 }));
		const data = name === 'b.example' && label === 'TXT' ? [`"${include}"`] : (zone[`${name} ${label}`] ?? []);
		return Promise.resolve(
			createDohResponse(
				[{ name, type }],
				data.map((value) => ({ name, type, TTL: 300, data: value })),
			),
		);
	});
}

const READ = 'v=spf1 ip4:192.0.2.0/24 -all';

describe('a direct check_spf call', () => {
	const call = async (record: string, include: string, format = 'full') => {
		mockDomain(record, include);
		const result = await handleToolsCall({ name: 'check_spf', arguments: { domain: 'example.com', format } });
		return result.content.map((part) => ('text' in part ? part.text : '')).join('\n');
	};

	it.each(['full', 'compact'])('is not a clean pass while an include is unread (%s)', async (format) => {
		const text = await call('v=spf1 include:b.example -all', 'SERVFAIL', format);
		expect(text).toContain('**Verdict:** Not assessed');
		expect(text).not.toMatch(/Passed|100\/100/);
		expect(text).toMatch(NOTE);
	});

	it.each(['full', 'compact'])('names the unread include beside another finding (%s)', async (format) => {
		const text = await call('v=spf1 include:b.example ~all', 'SERVFAIL', format);
		expect(text).toContain('**Verdict:** Findings');
		expect(text).toMatch(NOTE);
	});

	it('still fails a record that lets any server send', async () => {
		const text = await call('v=spf1 include:b.example +all', 'SERVFAIL');
		expect(text).toContain('**Verdict:** Findings');
		expect(text).toContain('Permissive SPF');
		expect(text).toMatch(NOTE);
	});

	it('is clean when the include was read', async () => {
		const text = await call('v=spf1 include:b.example -all', READ);
		expect(text).toContain('**Verdict:** Clean');
		expect(text).toContain('100/100');
		expect(text).not.toContain('partly checked');
	});
});

describe('a scan', () => {
	const scan = (record: string, include: string) => {
		mockDomain(record, include);
		return scanDomain('example.com');
	};
	const spfOf = (result: ScanDomainResult) => result.checks.find((check) => check.category === 'spf')!;

	it('keeps the SPF score, names the include and is not cached', async () => {
		const first = await scan('v=spf1 include:b.example -all', 'SERVFAIL');
		expect(first.score.overall).not.toBeNull();
		expect(first.score.categoryScores.spf).toBe(100);
		expect(spfOf(first).verdictWithheld).toBeUndefined();
		expect(formatScanReport(first)).toMatch(NOTE);
		expect(formatScanReport(first, 'compact')).toMatch(NOTE);

		const second = await scan('v=spf1 include:b.example -all', READ);
		expect(second.cached).toBe(false);
		expect(formatScanReport(second)).not.toContain('partly checked');
	});

	it('is cached when the include was read', async () => {
		expect((await scan('v=spf1 include:b.example -all', READ)).cached).toBe(false);
		expect((await scan('v=spf1 include:b.example -all', READ)).cached).toBe(true);
	});
});

describe('the badge', () => {
	const badge = async (include: string) => {
		mockDomain('v=spf1 include:b.example -all', include);
		const ctx = createExecutionContext();
		const request = new Request('http://example.com/badge/example.com', { headers: { 'cf-connecting-ip': '203.0.113.71' } });
		const response = await worker.fetch(request, env, ctx);
		const svg = await response.text();
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(200);
		return svg;
	};

	it('says that SPF was only partly read, and only then', async () => {
		expect(await badge('SERVFAIL')).toMatch(/<title>DNS Security: [A-F]\+? — .*SPF was only partly read<\/title>/);
		expect(await badge(READ)).not.toContain('SPF');
	});
});

describe('the scan report', () => {
	const report = (unreadableTargets: string[] | undefined, findings: Finding[] = []) => {
		const metadata = unreadableTargets ? { unreadableTargets } : undefined;
		// No `partial` here: a scan's own post-processing rebuilds checks and drops it, but keeps metadata.
		const checks: CheckResult[] = [buildCheckResult('spf', findings, undefined, undefined, metadata)];
		const result: ScanDomainResult = {
			domain: 'example.com',
			score: computeScanScore(checks),
			checks,
			maturity: { stage: 3, label: 'Enforcing', description: 'x', nextStep: '' },
			context: null as unknown as ScanDomainResult['context'],
			cached: false,
			timestamp: '2026-12-30T00:00:00Z',
			scoringNote: null,
			adaptiveWeightDeltas: null,
			interactionEffects: [],
		};
		return { result, full: formatScanReport(result), compact: formatScanReport(result, 'compact') };
	};

	it('never says "No security issues found" while a name is unread', () => {
		const { full, compact } = report(['b.example']);
		for (const text of [full, compact]) {
			expect(text).toMatch(NOTE);
			expect(text).not.toMatch(/No security issues found|Excellent/);
			expect(text).toContain('Coverage is incomplete');
		}
		expect(full).toContain('Repeat the scan to fill evidence gaps');
	});

	it('names it beside other findings', () => {
		const { full, compact } = report(['b.example'], [createFinding('spf', 'SPF soft fail (~all)', 'low', 'x')]);
		for (const text of [full, compact]) {
			expect(text).toContain('SPF soft fail');
			expect(text).toMatch(NOTE);
		}
	});

	it('says nothing when everything was read', () => {
		const { result, full } = report(undefined);
		expect(full).toContain('No security issues found.');
		expect(full).not.toContain('partly checked');
		expect(buildStructuredScanResult(result)).not.toHaveProperty('unreadSpfTargets');
	});

	it('gives machine readers the names', () => {
		expect(buildStructuredScanResult(report(['b.example']).result).unreadSpfTargets).toEqual(['b.example']);
	});

	it('cleans the names and shortens a long list', () => {
		const names = ['<b>[x](y)`.example', ...Array.from({ length: 9 }, (_, i) => `n${i}.example`)];
		const line = report(names).compact.split('\n').find((text) => text.includes('partly checked'))!;
		expect(line).not.toMatch(/[<>`[\]]/);
		expect(line).toContain('n3.example and 5 more');
		expect(line).not.toContain('n4.example');
	});
});
