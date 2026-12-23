// SPDX-License-Identifier: BUSL-1.1

// Losing a control is a regression and nothing else; restoring it is an improvement and nothing
// else. Both sides are real scans over mocked DNS, so the findings are the checks' own.

import { describe, it, expect, afterEach, vi } from 'vitest';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();
afterEach(() => {
	restore();
	IN_MEMORY_CACHE.clear();
	vi.restoreAllMocks();
});

const DOMAIN = 'drift-probe.com';

function installDns(spf: string | null) {
	IN_MEMORY_CACHE.clear();
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = String(input instanceof Request ? input.url : input);
		if (!/dns-query|\/resolve|dns-json|dns\.google|cloudflare-dns/.test(url)) return Promise.resolve(new Response('', { status: 200 }));
		const parsed = new URL(url);
		const name = (parsed.searchParams.get('name') ?? DOMAIN).replace(/\.$/, '');
		const type = (parsed.searchParams.get('type') ?? 'A').toUpperCase();
		const answer = (code: number, data: string) =>
			Promise.resolve(createDohResponse([{ name, type: code }], [{ name, type: code, TTL: 300, data }]));
		if (type === 'NS' || type === '2') return answer(2, 'ns1.example-dns.com.');
		if (type === 'A' || type === '1') return answer(1, '192.0.2.10');
		if ((type === 'MX' || type === '15') && name === DOMAIN) return answer(15, '10 mail.drift-probe.com.');
		if (type === 'TXT' || type === '16') {
			if (name === DOMAIN && spf) return answer(16, `"${spf}"`);
			if (name === `_dmarc.${DOMAIN}`) return answer(16, '"v=DMARC1; p=reject; rua=mailto:d@drift-probe.com"');
		}
		return Promise.resolve(createDohResponse([], []));
	}) as unknown as typeof globalThis.fetch;
}

async function call(name: string, args: Record<string, unknown>) {
	const { handleToolsCall } = await import('../src/handlers/tools');
	const result = await handleToolsCall({ name, arguments: { domain: DOMAIN, format: 'full', ...args } });
	expect(result.isError).toBeFalsy();
	return result;
}

interface Drift {
	classification: string;
	improvements: Array<{ category: string; title: string }>;
	regressions: Array<{ category: string; title: string }>;
	baselineTimestamp: string | null;
	baselineAgeSeconds: number | null;
}

/** Save a scan taken with `before` published, then measure drift with `after` published. */
async function drift(before: string | null, after: string | null) {
	installDns(before);
	const saved = (await call('scan_domain', {})).structuredContent as { timestamp: string };
	installDns(after);
	const result = await call('analyze_drift', { baseline: JSON.stringify(saved) });
	return { saved, report: result.structuredContent as unknown as Drift, text: result.content.map((c) => c.text).join('\n') };
}

// `-all` emits only the info line "SPF record configured"; `~all` adds a low weakness that
// vanishes with the record and must not count as resolved.
describe.each(['v=spf1 mx -all', 'v=spf1 mx ~all'])('analyze_drift on losing and restoring "%s"', (spf) => {
	it('removing SPF is regressing, with nothing resolved', async () => {
		const { report, text } = await drift(spf, null);
		expect(report.classification).toBe('regressing');
		expect(report.improvements).toEqual([]);
		expect(report.regressions.map((f) => f.title)).toContain('No SPF record found');
		expect(text).not.toContain('Resolved Findings');
	});

	it('restoring SPF is improving, without listing the record itself as a new finding', async () => {
		const { report } = await drift(null, spf);
		expect(report.classification).toBe('improving');
		expect(report.improvements.map((f) => f.title)).toContain('No SPF record found');
		// A weak record's own weakness is a real new finding; a `-all` record has none.
		expect(report.regressions.map((f) => f.title)).toEqual(spf.endsWith('-all') ? [] : ['SPF soft fail (~all) with DMARC enforcement']);
	});
});

// These two absences are graded, not zeroed, so they do not declare `missingControl`.
describe.each([
	['dnssec', 'DNSSEC not enabled', 'high'],
	['dnssec', 'DNSSEC island of trust', 'high'],
	['caa', 'No CAA records', 'medium'],
])('losing %s (%s)', (category, title, severity) => {
	it('does not list the weakness that went with it as resolved', async () => {
		const { computeDrift } = await import('../src/tools/analyze-drift');
		const side = (overall: number, score: number, found: [string, string]) =>
			({
				overall,
				grade: 'B',
				categoryScores: { [category]: score },
				findings: [{ category, title: found[0], severity: found[1], detail: 'x' }],
				summary: '',
			}) as never;
		const report = computeDrift(DOMAIN, side(80, 85, ['An old weakness', 'medium']), side(70, 60, [title, severity]));
		expect(report.classification).toBe('regressing');
		expect(report.improvements).toEqual([]);
	});
});

it('publishing DNSSEC keys before the DS record is not a loss', async () => {
	const { computeDrift } = await import('../src/tools/analyze-drift');
	const side = (title: string) =>
		({
			overall: 70,
			grade: 'B',
			categoryScores: { dnssec: 60 },
			findings: [{ category: 'dnssec', title, severity: 'high', detail: 'x' }],
			summary: '',
		}) as never;
	expect(computeDrift(DOMAIN, side('DNSSEC not enabled'), side('DNSSEC island of trust')).classification).toBe('mixed');
});

describe('analyze_drift states the age of the baseline', () => {
	const spf = 'v=spf1 mx -all';

	it('from a saved scan', async () => {
		const { saved, report, text } = await drift(spf, spf);
		expect(report.baselineTimestamp).toBe(saved.timestamp);
		expect(report.baselineAgeSeconds).toBeGreaterThanOrEqual(0);
		expect(text).toContain(`**Baseline:** scanned ${saved.timestamp}`);
	});

	it('in days for an old one, in both formats', async () => {
		const { computeDrift, formatDriftReport } = await import('../src/tools/analyze-drift');
		const side = { overall: 80, grade: 'B', categoryScores: {}, findings: [], summary: '' } as never;
		const threeDaysAgo = new Date(Date.now() - 3 * 86_400_000).toISOString();
		const report = computeDrift(DOMAIN, side, side, threeDaysAgo);
		for (const format of ['full', 'compact'] as const) expect(formatDriftReport(report, format)).toContain('3 days old');
	});

	it('and says it is unknown when the baseline carries none', async () => {
		const { computeDrift, formatDriftReport } = await import('../src/tools/analyze-drift');
		const side = { overall: 80, grade: 'B', categoryScores: {}, findings: [], summary: '' } as never;
		const report = computeDrift(DOMAIN, side, side, 'not a date');
		expect(report.baselineAgeSeconds).toBeNull();
		expect(formatDriftReport(report)).toContain('age unknown');
	});

	it('keeps the timestamp through the saved-scan converter', async () => {
		const { driftBaselineFromScan } = await import('../src/lib/drift-baseline');
		const timestamp = '2026-04-05T00:00:00.000Z';
		expect(driftBaselineFromScan({ score: 80, grade: 'B', categoryScores: {}, findings: [], timestamp })).toMatchObject({ timestamp });
	});

	it('the tool description states the 5-minute limit', async () => {
		const { TOOLS } = await import('../src/schemas/tool-definitions');
		expect(TOOLS.find((t) => t.name === 'analyze_drift')?.description).toContain('5 minutes');
	});
});
