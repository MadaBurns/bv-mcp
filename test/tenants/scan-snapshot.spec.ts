// SPDX-License-Identifier: BUSL-1.1

/**
 * Unit coverage for `toTenantScanSnapshot`'s `maturityStage` projection.
 *
 * SQ-170 found that on tenant-db-tenant-pilot-1 the ungraded-by-design rows
 * (NXDOMAIN / SERVFAIL / no-records domains) were persisted with
 * `maturity_stage: 0` — the same value the ladder uses for a genuinely
 * "Unprotected" domain — because `buildNonResolvingResult` /
 * `buildDnsBrokenResult` (src/tools/scan-domain.ts:353-386, :408) set
 * `maturity: { stage: 0, ... }` as a placeholder (no `indeterminate` flag,
 * since a dead domain never reaches the email-auth ladder), and the old
 * snapshot logic only nulled the stage when `indeterminate === true`. A
 * domain with no measured score has no measured posture, so the stage must
 * be `null` whenever `score.overall` is `null` — never `0`.
 */

import { describe, expect, it } from 'vitest';
import { SCORING_MODEL_VERSION } from '../../src/lib/scoring-version';
import { reusableScan } from '../../src/tenants/scan-reuse';
import { parseTenantScanSnapshot, toTenantScanSnapshot } from '../../src/tenants/scan-snapshot';
import type { ScanDomainResult } from '../../src/tools/scan-domain';
import { makeScanDomainResult } from '../helpers/scan-capture';

describe('toTenantScanSnapshot maturityStage', () => {
	it('nulls maturity_stage for an NXDOMAIN-shaped (ungraded) scan, even though the raw stage is 0', () => {
		// Mirrors buildNonResolvingResult's shape (src/tools/scan-domain.ts:353-386):
		// score.overall/grade are null, and maturity carries a placeholder stage 0
		// with no `indeterminate` flag.
		const result = {
			domain: 'does-not-resolve.example.com',
			score: {
				overall: null,
				grade: null,
				categoryScores: {},
				findings: [],
				summary: 'does-not-resolve.example.com does not resolve (NXDOMAIN)',
				evidence: { attempted: 0, completed: 0, ratio: 0 },
			},
			checks: [],
			maturity: {
				stage: 0,
				label: 'Does not resolve',
				description: 'does-not-resolve.example.com does not resolve (NXDOMAIN)',
				nextStep: 'Confirm the domain is registered and has authoritative nameservers.',
			},
			resolves: false,
		} as unknown as ScanDomainResult;

		expect(toTenantScanSnapshot(result)).toEqual({
			score: null,
			grade: null,
			maturityStage: null,
			findings: [],
			unmeasured: [],
			refusedLookups: 0,
			scoringModelVersion: SCORING_MODEL_VERSION,
		});
	});

	it('still persists maturity_stage 0 for a genuinely Unprotected scan (score present)', () => {
		// Mirrors the real "Stage 0 — Unprotected" branch (src/tools/scan/maturity-staging.ts:543-549):
		// SPF/DMARC were measured and are simply absent, and the scan produced a real score.
		const result = {
			domain: 'unprotected.example.com',
			score: {
				overall: 42,
				grade: 'D',
				categoryScores: {},
				findings: [],
				summary: 'scored',
				evidence: { attempted: 19, completed: 19, ratio: 1 },
			},
			checks: [],
			maturity: {
				stage: 0,
				label: 'Unprotected',
				description: 'No email authentication — any server can send email as this domain.',
				nextStep: 'Publish SPF and DMARC records to begin protecting your domain.',
			},
		} as unknown as ScanDomainResult;

		expect(toTenantScanSnapshot(result)).toEqual({
			score: 42,
			grade: 'D',
			maturityStage: 0,
			findings: [],
			unmeasured: [],
			refusedLookups: 0,
			scoringModelVersion: SCORING_MODEL_VERSION,
		});
	});
});

describe('unmeasured checks in the stored scan copy', () => {
	it('lists the checks that timed out or errored, and only those', () => {
		const result = makeScanDomainResult('example.com');
		const check = result.checks[0];
		result.checks = [
			check,
			{ ...check, category: 'dmarc', checkStatus: 'error' },
			{ ...check, category: 'ssl', checkStatus: 'timeout' },
			{ ...check, category: 'mx', checkStatus: undefined },
		];
		expect(toTenantScanSnapshot(result).unmeasured).toEqual(['dmarc', 'ssl']);
	});

	it.each([
		['a name whose lookup failed', { reason: 'names_not_checked' }, true],
		['a fingerprint request that was cut short', { errorKind: 'timeout' }, true],
		['a certificate index that did not answer', { ctIndexFallback: 'failed' }, true],
		['no certificate index configured', { ctIndexFallback: 'unbound' }, false],
		['a platform DNS can never answer for', { errorKind: 'wildcard_suffix' }, false],
	])('takeover sweep with %s', (_label, metadata, listed) => {
		const result = makeScanDomainResult('example.com');
		const check = result.checks[0];
		const finding = { category: 'subdomain_takeover' as const, title: 'Note', severity: 'info' as const, detail: '', metadata };
		result.checks = [{ ...check, category: 'subdomain_takeover', checkStatus: undefined, findings: [finding] }];
		expect(toTenantScanSnapshot(result).unmeasured).toEqual(listed ? ['subdomain_takeover'] : []);
	});

	it('keeps the list when a stored scan is replayed under a new cycle', () => {
		const stored = { score: 73, grade: 'C+', maturityStage: 2, findings: [], unmeasured: ['dmarc'] };
		expect(parseTenantScanSnapshot(JSON.stringify(stored))).toEqual(stored);
	});

	it('still accepts a scan stored before the list existed, without inventing one', () => {
		const older = { score: 73, grade: 'C+', maturityStage: 2, findings: [] };
		const parsed = parseTenantScanSnapshot(JSON.stringify(older));
		expect(parsed).toEqual(older);
		expect(parsed).not.toHaveProperty('unmeasured');
	});
});

describe('tenant scan reuse', () => {
	const snapshot = {
		...toTenantScanSnapshot({ ...makeScanDomainResult('example.com'), scoringConfigHash: 'abc' }),
		observedFingerprint: 'a'.repeat(32),
	};
	it('stores unread SPF as unmeasured and never replays it on a matching fingerprint', async () => {
		const result = makeScanDomainResult('example.com');
		result.checks = [{ ...result.checks[0], category: 'spf', metadata: { unreadableTargets: ['include.example.com'] } }];
		const { unmeasured } = toTenantScanSnapshot(result);
		expect(unmeasured).toEqual(['spf']);
		const row = { result_json: JSON.stringify({ ...snapshot, unmeasured }), scan_at: 7 };
		expect(reusableScan(row, 3600007, 'abc')).toBeNull();

		const { comparableFindings } = await import('../../src/tenants/alerts');
		const issue = { domain: 'example.com', category: 'spf', title: 'Permissive SPF', severity: 'critical' as const };
		const previous = { findings: [issue], unmeasured: new Set<string>() };
		const partial = { findings: [], unmeasured: new Set(unmeasured) };
		const carried = comparableFindings(partial, [previous]);
		expect(carried.current).toEqual(carried.baseline);
		expect(carried.current).toHaveLength(1);
		const clear = comparableFindings({ ...partial, unmeasured: new Set() }, [partial, previous]);
		expect(clear.current).toEqual([]);
		expect(clear.baseline).toHaveLength(1);
	});

	it('round-trips provenance and permits a measurement made just now', () => {
		expect(snapshot).toMatchObject({ scoringModelVersion: SCORING_MODEL_VERSION, scoringConfigHash: 'abc', refusedLookups: 0 });
		expect(reusableScan({ result_json: JSON.stringify(snapshot), scan_at: 7 }, 7, 'abc')).toEqual({ snapshot, measuredAt: 7 });
	});
	it.each([
		{ score: null }, { grade: null }, { scoringModelVersion: undefined }, { scoringConfigHash: undefined },
		{ observedFingerprint: null }, { observedFingerprint: undefined }, { observedFingerprint: 'invalid' },
		{ refusedLookups: undefined }, { scoringModelVersion: 'old' }, { scoringConfigHash: 'other' }, { refusedLookups: 3 },
	])('reads but does not replay %o', (override) => {
		const result_json = JSON.stringify({ ...snapshot, ...override });
		expect(parseTenantScanSnapshot(result_json)).toEqual(JSON.parse(result_json));
		expect(reusableScan({ result_json, scan_at: 7 }, 8, 'abc')).toBeNull();
	});
});
