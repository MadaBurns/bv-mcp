// SPDX-License-Identifier: BUSL-1.1

import { describe, it, expect, afterEach, vi } from 'vitest';
import type { CheckCategory, ScanScore, DomainContext, Finding } from '../src/lib/scoring';
import { getProfileWeights } from '../src/lib/scoring';
import type { ScanDomainResult, MaturityStage } from '../src/tools/scan-domain';
import { buildStructuredScanResult } from '../src/tools/scan/format-report';
import { compactStructuredScanResult } from '../src/tools/scan/compact-structured';
import { driftBaselineFromScan } from '../src/lib/drift-baseline';
import { IN_MEMORY_CACHE } from '../src/lib/cache';
import { setupFetchMock, createDohResponse } from './helpers/dns-mock';

const { restore } = setupFetchMock();
afterEach(() => {
	restore();
	IN_MEMORY_CACHE.clear();
	vi.restoreAllMocks();
});

const MARKER = 'SAVED-SCAN-ONLY marker finding';

function savedScan(overall: number | null, grade: string | null): ScanDomainResult {
	const findings = [
		{ category: 'dnssec', title: MARKER, severity: 'high', detail: 'some detail' },
		{ category: 'spf', title: 'SPF ok', severity: 'info', detail: 'more detail' },
	] as Finding[];
	return {
		domain: 'drift-probe.com',
		score: {
			overall,
			grade,
			categoryScores: { spf: 100, dmarc: 40, dnssec: 40 } as Record<CheckCategory, number>,
			findings,
			summary: 'ok',
			evidence: { attempted: 19, completed: 19, ratio: 1 },
		} as unknown as ScanScore,
		checks: [],
		maturity: null as unknown as MaturityStage,
		context: { profile: 'mail_enabled', signals: [], weights: getProfileWeights('mail_enabled'), detectedProvider: null } as DomainContext,
		cached: false,
		timestamp: '2026-04-05T00:00:00Z',
		scoringNote: null,
		adaptiveWeightDeltas: null,
		interactionEffects: [],
	};
}

function installResolvingDnsFetch() {
	globalThis.fetch = vi.fn().mockImplementation((input: string | URL | Request) => {
		const url = String(input instanceof Request ? input.url : input);
		if (/dns-query|\/resolve|dns-json|dns\.google|cloudflare-dns/.test(url)) {
			const parsed = new URL(url);
			const name = (parsed.searchParams.get('name') ?? 'drift-probe.com').replace(/\.$/, '');
			const type = (parsed.searchParams.get('type') ?? 'A').toUpperCase();
			if (type === 'NS' || type === '2') {
				return Promise.resolve(createDohResponse([{ name, type: 2 }], [{ name, type: 2, TTL: 300, data: 'ns1.example-dns.com.' }]));
			}
			if (type === 'A' || type === '1') {
				return Promise.resolve(createDohResponse([{ name, type: 1 }], [{ name, type: 1, TTL: 300, data: '192.0.2.10' }]));
			}
			return Promise.resolve(createDohResponse([], []));
		}
		return Promise.resolve(new Response('', { status: 200 }));
	}) as unknown as typeof globalThis.fetch;
}

async function runDrift(baseline: string) {
	installResolvingDnsFetch();
	const { handleToolsCall } = await import('../src/handlers/tools');
	return handleToolsCall({ name: 'analyze_drift', arguments: { domain: 'drift-probe.com', baseline } });
}

describe('analyze_drift accepts a saved scan_domain result as baseline', () => {
	it('full structured result produces a drift report', async () => {
		const structured = buildStructuredScanResult(savedScan(99, 'A+'));
		const result = await runDrift(JSON.stringify(structured));
		expect(result.isError).toBeFalsy();
		const drift = result.structuredContent as { improvements: Array<{ title: string }>; scoreDelta: number | null };
		expect(drift.scoreDelta).not.toBeNull();
		expect(drift.improvements.map((f) => f.title)).toContain(MARKER);
	});

	it('compact structured result (findings without detail) produces a drift report', async () => {
		const compact = compactStructuredScanResult(buildStructuredScanResult(savedScan(99, 'A+')));
		expect(compact.findings.find((f) => f.severity === 'info')).not.toHaveProperty('detail');
		const result = await runDrift(JSON.stringify(compact));
		expect(result.isError).toBeFalsy();
		const drift = result.structuredContent as { improvements: Array<{ title: string }> };
		expect(drift.improvements.map((f) => f.title)).toContain(MARKER);
	});

	it('an ungraded scan result is still refused', async () => {
		const structured = buildStructuredScanResult(savedScan(null, null));
		const result = await runDrift(JSON.stringify(structured));
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result.content)).toContain('Invalid baseline');
	});

	it('refuses a saved scan with no findings array instead of treating it as empty', async () => {
		const { findings: _findings, ...withoutFindings } = buildStructuredScanResult(savedScan(99, 'A+'));
		for (const baseline of [withoutFindings, { ...withoutFindings, findings: 'x' }]) {
			const result = await runDrift(JSON.stringify(baseline));
			expect(result.isError).toBe(true);
			expect(JSON.stringify(result.content)).toContain('Invalid baseline');
		}
	});

	it('refuses a saved scan taken for a different domain', async () => {
		const structured = { ...buildStructuredScanResult(savedScan(99, 'A+')), domain: 'other-probe.com' };
		const result = await runDrift(JSON.stringify(structured));
		expect(result.isError).toBe(true);
		expect(JSON.stringify(result.content)).toContain('different domain');
	});

	it('accepts the saved domain in another letter case or with a trailing dot', async () => {
		const structured = { ...buildStructuredScanResult(savedScan(99, 'A+')), domain: 'Drift-Probe.com.' };
		const result = await runDrift(JSON.stringify(structured));
		expect(result.isError).toBeFalsy();
	});

	it('drops null categoryScores entries and refuses ungraded input in the shared helper', () => {
		const scan = { score: 80, grade: 'B', categoryScores: { spf: 100, ssl: null }, findings: [] };
		expect(driftBaselineFromScan(scan)).toEqual({ overall: 80, grade: 'B', categoryScores: { spf: 100 }, findings: [] });
		expect(driftBaselineFromScan({ ...scan, score: null })).toBeNull();
	});
});
